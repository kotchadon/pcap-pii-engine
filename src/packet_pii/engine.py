"""Packet capture -> TCP streams -> HTTP messages -> traceable PII findings.

HTTP/1.x request-response pairing is best-effort: it uses direction, stream
order and packet timing, and makes no claim to understand encrypted HTTP/2 or
missing session context.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
import re
import hashlib
import json
import resource
import sys
import time
from urllib.parse import urlsplit
from .memory import current_rss_bytes as _current_rss_bytes

from .investigation import message_metadata
from .capture import (CaptureDiagnostics, read_frames, decode_tcp, decode_tcp_with_reason, EVIDENCE_LOSS_REASONS,
                      endpoint_key, reassemble_detailed, sequence_offset, split_tcp_sessions, TcpPacket, TcpDecoder, with_endpoints,
                      DEFAULT_DIRECTION_LIMIT_BYTES, MAX_DIRECTION_LIMIT_BYTES)
from .http_extract import (HttpMessage, parse_http_stream_detailed, parse_http_stream_with_spans, extract_fields, body_skip_reason,
                           MAX_MESSAGES, MAX_FIELDS)
from .http_evidence import evidence_for_fields
from .http2_extract import PREFACE, parse_http2_connection, http2_evidence_for_fields
from .evidence import (EVIDENCE_VERSION, EVIDENCE_ARRAYS, packet_metadata, stream_rows,
                       field_metadata, attach_finding_evidence)
from .detect import detect_fields, MAX_FIELD_LENGTH
from .ml_runner import MLBatchRunner, MLWorkBudget
from .hybrid import MLWorkBudget as LegacyMLWorkBudget
from .ml.detector import ContextualPIIDetector


class AnalysisLimitError(ValueError):
    """The analysis exceeded configured resources; no partial report is returned."""


MIB = 1024 * 1024
GIB = 1024 * MIB


@dataclass(frozen=True)
class AnalysisLimits:
    """Validated retention/work budgets; profiles never change Standard defaults.

    RSS is a sampled process guard, not an OS reservation. Historical peaks
    alone do not reject later scans when current RSS is below the same budget.
    Prefer analyze_to_report for large workloads: analyze materializes results.
    """
    max_capture_bytes: int = 128 * MIB
    max_packets: int = 100_000
    max_flows: int = 20_000
    max_tcp_payload_bytes: int = 64 * MIB
    max_report_bytes: int = 512 * MIB
    max_findings: int = 500_000
    max_memory_bytes: int = GIB

    def __post_init__(self) -> None:
        ceilings = dict(max_capture_bytes=512*MIB, max_packets=2_000_000,
                        max_flows=300_000, max_tcp_payload_bytes=512*MIB,
                        max_report_bytes=6*GIB, max_findings=4_000_000,
                        max_memory_bytes=6*GIB)
        for key, value in asdict(self).items():
            if type(value) is not int or value <= 0:
                raise ValueError(f'{key} must be a positive integer')
            if value > ceilings[key]:
                raise ValueError(f'{key} exceeds supported configuration ceiling {ceilings[key]}')

    @classmethod
    def for_profile(cls, profile: str = 'standard', **overrides) -> 'AnalysisLimits':
        profiles = {
            'standard': {},
            'large': dict(max_capture_bytes=256*MIB, max_packets=500_000,
                          max_flows=100_000, max_tcp_payload_bytes=192*MIB,
                          max_report_bytes=GIB, max_findings=2_000_000,
                          max_memory_bytes=3*GIB),
            'stress': dict(max_capture_bytes=512*MIB, max_packets=2_000_000,
                           max_flows=300_000, max_tcp_payload_bytes=480*MIB,
                           max_report_bytes=2*GIB, max_findings=4_000_000,
                           max_memory_bytes=4*GIB),
            # Separate opt-in evidence budget: no extra RAM or packet allowance.
            # Requires a disk-backed indexed report and free-disk reservation.
            'dense': dict(max_capture_bytes=512*MIB, max_packets=2_000_000,
                          max_flows=300_000, max_tcp_payload_bytes=480*MIB,
                          max_report_bytes=6*GIB, max_findings=4_000_000,
                          max_memory_bytes=4*GIB),
        }
        if profile not in profiles:
            raise ValueError('profile must be standard, large, stress or dense')
        return cls(**(profiles[profile] | overrides))


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == 'darwin' else peak * 1024)


class _MemoryGuard:
    """Per-scan attribution of the lifetime high water, with current RSS checks.

    New process peaks above budget and current excess always fail. An older
    high water can pass only with a valid current reading within budget.
    Transient spikes below an older peak between samples may be missed.
    Process RSS includes the model and other threads; it is not a scan delta.
    """
    def __init__(self,budget):
        self.limit=budget.max_memory_bytes
        self.start_peak=_peak_rss_bytes()

    def check(self,stage=None):
        peak=_peak_rss_bytes();current=_current_rss_bytes()
        if current is not None and current>self.limit:
            observed,basis=current,'current process RSS'
        elif peak>self.limit and peak>self.start_peak:
            observed,basis=peak,'new process peak during analysis'
        elif peak>self.limit and current is None:
            observed,basis=peak,'historical peak; current RSS unavailable'
        else:
            return
        raise AnalysisLimitError(f'Analysis exceeded configured process memory budget: {basis} '
                                 f'{observed//MIB} MiB > {self.limit//MIB} MiB during {stage or "analysis"}')


def _check_memory(budget: AnalysisLimits, guard=None, stage=None) -> None:
    if guard is not None:
        guard.check(stage)
    elif _peak_rss_bytes() > budget.max_memory_bytes:
        raise AnalysisLimitError('Analysis exceeded configured process memory budget')


@dataclass
class _Record:
    message: HttpMessage
    direction: tuple[str, int, str, int]
    timestamp: float
    start_offset: int
    span: object = None
    stream: bytes = b''
    stream_id: str = ''
    protocol: str = 'http/1'
    message_id: str = ''
    request_id: str | None = None
    paired: bool = False
    ordinal: int = 0  # 1-based position among the same-direction messages of this TCP session


def safe_http_start_line(line: str, include_path: bool = False) -> str:
    """Redact URI paths/queries by default; remove untrusted reason phrases.

    Paths can themselves contain emails, session tokens, or user identifiers.
    An investigator who explicitly opts into raw values can see the URI path,
    but query strings remain excluded from start-line metadata.
    """
    parts = line.split(' ', 2)
    if len(parts) == 3 and not line.startswith('HTTP/'):
        url = urlsplit(parts[1])
        path = (url.path or '/') if include_path else '[path-redacted]'
        return f'{parts[0]} {path} {parts[2]}'[:300]
    if line.startswith('HTTP/'):
        return ' '.join(parts[:2])[:300]
    return line[:300]


_SAFE_FIELD_SEGMENT = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,63}(?:\[[0-9]{1,8}\])*\Z')


def safe_field_location(location: str, include_values: bool = False) -> str:
    """Preserve useful paths while redacting suspicious attacker-controlled keys.

    JSON keys, query parameter names and multipart field names may themselves
    contain secrets or PII. The original path is still used by the detector;
    only its exported representation is redacted. This is a conservative
    syntactic filter, not a proof of complete anonymization.
    """
    if include_values:
        return location
    # A dot inside an email/identifier could masquerade as path nesting.
    # Collapse the entire attacker-controlled suffix rather than exposing it.
    if '@' in location or any(ord(c) < 32 for c in location):
        prefix = location.split('.', 1)[0]
        return f'{prefix}.[redacted-key]'
    return '.'.join(segment if _SAFE_FIELD_SEGMENT.fullmatch(segment)
                    else '[redacted-key]' for segment in location.split('.'))


def _timestamp_for_byte(segments: list[TcpPacket], offset: int, base_seq: int | None = None) -> float:
    """Capture time of the TCP segment carrying the message's first byte.

    A segment received later in capture order may still have an earlier TCP
    sequence number. For that reason we map the stream byte offset to sequence
    numbers, not to input record order or the first SYN timestamp.
    """
    if base_seq is None:
        base_seq = reassemble_detailed(segments).base_seq
    times = [p.timestamp for p in segments if p.payload and base_seq is not None
             and sequence_offset(p.seq + bool(p.flags & 2), base_seq) <= offset
             < sequence_offset(p.seq + bool(p.flags & 2), base_seq) + len(p.payload)]
    if not times:
        raise ValueError('No captured payload proves the requested stream offset')
    return min(times)


def _pair_requests(records: list[_Record], fid: str) -> tuple[int, int, int]:
    """Correlate HTTP/1.x responses FIFO, but only for unambiguous directions.

    One initiating direction and one opposing response direction are required.
    Interim 1xx responses are linked without consuming their request, except
    101 Switching Protocols which is a terminal protocol switch. Capture gaps,
    multiplexing, and TCP tuple reuse remain limitations.
    """
    requests = [r for r in records if r.message.is_request]
    responses = [r for r in records if not r.message.is_request]
    reqdirs = {r.direction for r in requests}
    respdirs = {r.direction for r in responses}
    for index, r in enumerate(requests, 1):
        r.request_id = f'{fid}_req_{index:04d}'

    paired = 0
    if len(reqdirs) == 1 and len(respdirs) == 1:
        reqdir = next(iter(reqdirs))
        respdir = next(iter(respdirs))
        if reqdir == (respdir[2], respdir[3], respdir[0], respdir[1]):
            pending = 0
            for response in responses:
                if pending >= len(requests):
                    break
                request = requests[pending]
                # Avoid attributing earlier orphan traffic to a later request.
                if response.timestamp < request.timestamp:
                    continue
                response.request_id = request.request_id
                response.paired = True
                status = int(response.message.start_line.split(' ', 2)[1])
                if not (100 <= status < 200 and status != 101):
                    request.paired = True
                    paired += 1
                    pending += 1
    return (paired,
            sum(not r.paired for r in requests),
            sum(not r.paired for r in responses))


def _analyze(path: str | Path, threshold: float = 0.8,
            include_values: bool = False, *, display_nonsecret_values: bool = False,
            limits: AnalysisLimits | None = None, profile: str = 'standard',
            progress=None, _rows=None, timings=None,
            ml_detector: ContextualPIIDetector | None = None,
            ml_budget: 'MLWorkBudget | str | None' = None,
            ml_work_budget: 'LegacyMLWorkBudget | None' = None,
            field_observer=None, disposition_observer=None, _memory_guard=None) -> dict:
    if not 0 <= threshold <= 1:
        raise ValueError('Confidence threshold must be in [0,1]')
    selected = AnalysisLimits.for_profile(profile)
    budget = limits if limits is not None else selected
    if not isinstance(budget, AnalysisLimits):
        raise TypeError('limits must be AnalysisLimits')
    guard = _memory_guard if _memory_guard is not None else _MemoryGuard(budget)
    _check_memory(budget, guard, "start")
    # Dense is the explicit opt-in large-evidence path. Preserve every
    # ordinary profile's legacy 16 MiB TCP direction limit. This is still
    # bounded by the overall TCP payload budget and the supported ceiling.
    direction_budget = (min(MAX_DIRECTION_LIMIT_BYTES, budget.max_tcp_payload_bytes)
                        if profile == 'dense' else DEFAULT_DIRECTION_LIMIT_BYTES)
    def check_reassembly_memory():
        _check_memory(budget, guard, 'tcp_reassembly')
    if ml_work_budget is not None:
        if ml_budget is not None:
            raise ValueError('Choose ml_budget or ml_work_budget, not both')
        if not isinstance(ml_work_budget, LegacyMLWorkBudget):
            raise TypeError('ml_work_budget must be hybrid.MLWorkBudget')
        ml_budget = MLWorkBudget(max_fields=max(1, ml_work_budget.max_total_fields),
                                 max_characters=max(1, ml_work_budget.max_total_characters),
                                 batch_fields=ml_work_budget.max_fields_per_batch,
                                 batch_characters=ml_work_budget.max_characters_per_batch,
                                 max_field_chars=ml_work_budget.max_field_characters,
                                 name='legacy_explicit')
    if ml_budget is None:
        ml_budget = MLWorkBudget.for_profile('standard')
    elif isinstance(ml_budget, str):
        ml_budget = MLWorkBudget.for_profile(ml_budget)
    elif not isinstance(ml_budget, MLWorkBudget):
        raise TypeError('ml_budget must be an MLWorkBudget or a profile name')
    model_version = None
    if ml_detector is not None:
        model_version = ml_detector.model_version
        if (not isinstance(model_version, str) or not model_version.strip()
                or len(model_version) > 128):
            raise ValueError('ML detector must have a valid model_version')
    started = time.monotonic()
    stages = timings if timings is not None else {}
    for stage in ('read_decode_group','session_segmentation','reassembly','http_parse',
                  'field_extraction','field_http_evidence','rule_detection','ml_inference','result_aggregation'):
        stages[stage] = 0.0
    def emit(stage, **counts):
        _check_memory(budget, guard)
        if progress is not None:
            progress(dict(stage=stage, elapsed_seconds=time.monotonic()-started, **counts))
    emit('reading', packets=0, endpoint_pairs=0)
    read_started = time.perf_counter()
    diagnostics = CaptureDiagnostics()
    flow_packets: dict[tuple, list[TcpPacket]] = defaultdict(list)
    canonical_endpoints = {}
    decoder = TcpDecoder()
    evidence_rows = {name: [] if _rows is None else getattr(_rows, name) for name in EVIDENCE_ARRAYS}
    result_bytes = 0

    def append_evidence(kind, row):
        nonlocal result_bytes
        if _rows is None:
            result_bytes += len(json.dumps(row, ensure_ascii=False).encode('utf-8'))
            if result_bytes > budget.max_report_bytes:
                raise AnalysisLimitError('Analysis exceeded configured evidence/report budget')
        evidence_rows[kind].append(row)
    frames = bytes_processed = ignored = buffered_tcp_bytes = 0
    skipped_packets: dict[str, int] = {}
    for frame in read_frames(path, diagnostics=diagnostics,
                             max_file_bytes=budget.max_capture_bytes):
        if frames >= budget.max_packets:
            raise AnalysisLimitError('Capture exceeds configured packet limit')
        frames += 1
        bytes_processed += len(frame.data)
        packet, skip_reason = decoder.ingest(frame)
        append_evidence('packet_evidence', packet_metadata(frame, packet, skip_reason))
        if packet:
            key = endpoint_key(packet)
            if key not in flow_packets and len(flow_packets) >= budget.max_flows:
                raise AnalysisLimitError('Capture exceeds configured flow limit')
            if len(packet.payload) > budget.max_tcp_payload_bytes - buffered_tcp_bytes:
                raise AnalysisLimitError('Capture exceeds configured buffered TCP payload limit')
            buffered_tcp_bytes += len(packet.payload)
            # Reuse the retained pair, not newly decoded equal strings.
            key = canonical_endpoints.setdefault(key, key)
            direction = int((packet.src,packet.sport) != key[0])
            packet = with_endpoints(packet, key[direction][0], key[1-direction][0])
            flow_packets[key].append(packet)
        else:
            ignored += 1
            skip_reason = skip_reason or 'unclassified'
            skipped_packets[skip_reason] = skipped_packets.get(skip_reason, 0) + 1
        if frames % 4096 == 0:
            emit('reading', packets=frames, endpoint_pairs=len(flow_packets))
    fragment_counts = decoder.finish()
    fragment_losses = {k: v for k, v in fragment_counts.items() if k in EVIDENCE_LOSS_REASONS}
    stages['read_decode_group'] = time.perf_counter()-read_started
    emit('reconstructing', packets=frames, endpoint_pairs=len(flow_packets), sessions=0)

    findings = [] if _rows is None else _rows.findings
    http_count = http_flows = gaps = unterminated = http_uncertain_streams = 0
    unsafe_tcp_reasons = Counter()
    bodies_skipped: dict[str, int] = {}
    http2_streams = tls_streams = 0
    http2_connections_decoded = http2_messages = 0
    evidence_loss_packets = sum(n for r, n in skipped_packets.items() if r in EVIDENCE_LOSS_REASONS)
    fragment_loss_count = sum(fragment_losses.values())
    location_signals: dict[int, int] = {}  # digest(flow, message, location) -> bit 1 rules, bit 2 model; no values retained
    transactions = orphan_requests = orphan_responses = 0
    flow_summaries = [] if _rows is None else _rows.flows
    ml_coverage = [] if _rows is None else _rows.ml_field_coverage
    sessions_processed = 0
    invalidated_datagrams = 0
    fields_extracted = rules_findings = ml_findings = 0
    contexts: dict[int, tuple] = {}  # messages whose ML results are still pending: ticket -> (provenance, rule entries)
    ticket_seq = 0
    runner = None
    if ml_detector is not None:
        def ml_checkpoint(counts):
            emit('ml_inference', findings=len(findings),
                 ml_inference_batches=counts.get('ml_batches', 0),
                 ml_fields_evaluated=counts.get('ml_fields_evaluated_so_far', 0), **counts)
        def observe_disposition(ticket, index, raw_status):
            row = contexts[ticket][2]
            status = raw_status.split(':', 1)[0]
            if status not in row['index_ranges_by_status']:
                raise ValueError('Unrecognised ML field status')
            def append_index(ranges):
                if ranges and ranges[-1][1] == index:
                    ranges[-1][1] = index + 1
                else:
                    ranges.append([index, index + 1])
            append_index(row['index_ranges_by_status'][status])
            if status == 'skipped':
                reason = raw_status.split(':', 1)[1]
                reason = 'ml_field_path_too_long' if reason == 'location_too_long' else 'ml_' + reason
                append_index(row['skip_reason_index_ranges'].setdefault(reason, []))
            if disposition_observer is not None:
                disposition_observer(contexts[ticket][0]['http_message_id'], index, raw_status)
        runner = MLBatchRunner(ml_detector, ml_budget, include_values=include_values,
                               display_nonsecret_values=display_nonsecret_values,
                               checkpoint=ml_checkpoint, disposition=observe_disposition,
                               zero_work=bool(ml_work_budget and ml_work_budget.max_total_fields == 0))

    def publish(provenance, entries, field_map, field_count):
        """Attach provenance and append one message's findings (rules first, then model), enforcing result budgets."""
        nonlocal result_bytes, ml_findings
        tick = time.perf_counter()
        for entry in entries:
            if len(findings) >= budget.max_findings:
                raise AnalysisLimitError('Analysis exceeded configured findings limit')
            attach_finding_evidence(entry, provenance['http_message_id'], field_map, field_count)
            entry['location'] = safe_field_location(entry['location'], include_values)
            entry.update(provenance)
            if _rows is None:
                result_bytes += len(json.dumps(entry,ensure_ascii=False).encode('utf-8'))
                if result_bytes > budget.max_report_bytes:
                    raise AnalysisLimitError('Analysis exceeded configured report budget')
            key = int.from_bytes(hashlib.blake2b(
                f"{provenance['flow_id']}\0{provenance['http_message_id']}\0{entry['location']}".encode('utf-8', 'surrogatepass'),
                digest_size=8).digest(), 'big')
            location_signals[key] = location_signals.get(key, 0) | (2 if entry['detector'] == 'bilstm' else 1)
            ml_findings += entry['detector'] == 'bilstm'
            findings.append(entry)
            if len(findings) % 1024 == 0:
                _check_memory(budget, guard)
        stages['result_aggregation'] += time.perf_counter()-tick

    def drain():
        for ticket, model_entries in runner.take_ready():
            provenance, rule_entries, _coverage_row, field_map, field_count = contexts.pop(ticket)
            publish(provenance, rule_entries + model_entries, field_map, field_count)

    for i, (endpoints, packed) in enumerate(flow_packets.items(), start=1):
        tick = time.perf_counter()
        packets = [p for p in packed if p.fragment_evidence is None or p.fragment_evidence.trusted]
        invalidated_datagrams += len(packed)-len(packets)
        sessions = split_tcp_sessions(packets)
        # All capture records were retained until EOF. Only now is release safe.
        flow_packets[endpoints] = []
        stages['session_segmentation'] += time.perf_counter()-tick
        for session_index, packets in enumerate(sessions, 1):
            sessions_processed += 1
            if sessions_processed > budget.max_flows:
                raise AnalysisLimitError('Capture exceeds configured session/flow limit')
            fid = f'flow_{i:04d}' + (f'_session_{session_index:04d}' if len(sessions)>1 else '')
            directions: dict[tuple, list[TcpPacket]] = defaultdict(list)
            for packet in packets:
                directions[(packet.src, packet.sport, packet.dst, packet.dport)].append(packet)
            records: list[_Record] = []
            flow_gaps = flow_unterminated = 0
            flow_http_diagnostics = []
            assemblies = {}
            for direction, segs in directions.items():
                tick = time.perf_counter()
                if profile == 'dense':
                    assembled = reassemble_detailed(
                        segs, max_direction_bytes=direction_budget,
                        memory_check=check_reassembly_memory)
                    assemblies[direction] = assembled
                    if len(assembled.data) >= DEFAULT_DIRECTION_LIMIT_BYTES:
                        check_reassembly_memory()
                    del assembled
                else:
                    assemblies[direction] = reassemble_detailed(segs)
                stages['reassembly'] += time.perf_counter()-tick
            stream_ids = {d: f'{fid}_direction_{n}' for n, d in enumerate(directions)}
            h2_client = next((d for d, a in assemblies.items() if a.safe_prefix.startswith(PREFACE)), None)
            h2_result = None
            if h2_client is not None:
                reverse = (h2_client[2], h2_client[3], h2_client[0], h2_client[1])
                server_bytes = assemblies[reverse].safe_prefix if reverse in assemblies else b''
                h2_result = parse_http2_connection(assemblies[h2_client].safe_prefix, server_bytes)
                http2_connections_decoded += bool(h2_result.messages)
                # Only complete messages are admitted to existing detection APIs.
                for item in h2_result.messages:
                    if not item.complete:
                        continue
                    direction = h2_client if item.direction == 'client_to_server' else reverse
                    records.append(_Record(item.message, direction,
                        _timestamp_for_byte(directions[direction], item.start_offset, assemblies[direction].base_seq),
                        item.start_offset, span=item, stream=assemblies[direction].safe_prefix,
                        stream_id=stream_ids[direction], protocol='h2'))
                    http2_messages += 1
                http2_streams += bool(h2_result.diagnostics)
            # Cache request parsing; response framing uses the observed methods.
            request_cache = {}
            if h2_result is None:
                for direction, assembled in assemblies.items():
                    if assembled.safe_prefix and not assembled.safe_prefix.startswith(b'HTTP/'):
                        notes = []
                        request_spans = parse_http_stream_with_spans(assembled.safe_prefix, diagnostics=notes)
                        request_cache[direction] = (request_spans, notes)
            for direction_index, (direction, segs) in enumerate(directions.items()):
                tick = time.perf_counter()
                assembled = assemblies[direction]
                stream_id = f'{fid}_direction_{direction_index}'
                for source_row in stream_rows(stream_id, fid, direction, assembled, segs):
                    append_evidence('stream_evidence', source_row)
                stream, missing = assembled.safe_prefix, assembled.unsafe
                stages['reassembly'] += time.perf_counter()-tick
                if missing:
                    gaps += 1
                    flow_gaps += 1
                    # The legacy stream_gaps counter includes all unsafe TCP
                    # directions, not only missing packet bytes. An observed
                    # reset or conflicting overlap is a different uncertainty.
                    # Preserve the conservative incomplete flag, but expose
                    # the actual reason instead of claiming packet loss.
                    issues = {'sequence_gap', 'conflicting_overlap',
                              'fin_boundary_mismatch', 'direction_limit',
                              'fragment_identity_reuse', 'mixed_directions',
                              'multiple_handshakes', 'reset_observed'}
                    seen = issues.intersection(assembled.diagnostics)
                    for reason in seen or {'unclassified_unsafe_stream'}:
                        unsafe_tcp_reasons[reason] += 1
                tick = time.perf_counter()
                if h2_result is not None:
                    notes = [d for d in h2_result.diagnostics if d['direction'] ==
                             ('client_to_server' if direction == h2_client else 'server_to_client')]
                    flow_http_diagnostics.extend({**d, 'stream_id': stream_id} for d in notes)
                    if any(d['incomplete'] for d in notes):
                        unterminated += 1
                        flow_unterminated += 1
                    if any(not d['incomplete'] for d in notes):
                        http_uncertain_streams += 1
                    stages['http_parse'] += time.perf_counter()-tick
                    continue
                if stream[:14] == b'PRI * HTTP/2.0':
                    http2_streams += 1
                elif stream[:2] in (b'\x16\x03', b'\x17\x03', b'\x15\x03'):
                    tls_streams += 1
                terminal_diagnostics = []
                reverse = (direction[2], direction[3], direction[0], direction[1])
                if direction in request_cache:
                    spans, terminal_diagnostics = request_cache[direction]
                else:
                    pending_requests = request_cache.get(reverse, ([], []))[0]
                    request_position = 0
                    def response_method(offset, status):
                        nonlocal request_position
                        if request_position >= len(pending_requests):
                            return None
                        request = pending_requests[request_position]
                        response_time = _timestamp_for_byte(segs, offset, assembled.base_seq)
                        request_time = _timestamp_for_byte(directions[reverse], request.start_offset,
                                                           assemblies[reverse].base_seq)
                        if response_time < request_time:
                            return None  # earlier orphan cannot inherit a later HEAD/CONNECT
                        if not (100 <= status < 200 and status != 101):
                            request_position += 1
                        return request.message.start_line.split(' ', 1)[0]
                    spans = parse_http_stream_with_spans(stream, diagnostics=terminal_diagnostics,
                                                        request_method_for_response=response_method)
                if any(d.incomplete for d in terminal_diagnostics):
                    unterminated += 1
                    flow_unterminated += 1
                if any(not d.incomplete for d in terminal_diagnostics):
                    http_uncertain_streams += 1
                for note in terminal_diagnostics:
                    flow_http_diagnostics.append({
                        'reason': note.reason, 'start_offset': note.start_offset,
                        'incomplete': note.incomplete,
                        'source_ip': direction[0], 'source_port': direction[1],
                        'destination_ip': direction[2], 'destination_port': direction[3]})
                if len(spans) == MAX_MESSAGES and spans[-1].end_offset < len(stream):
                    raise AnalysisLimitError('HTTP message limit prevents complete analysis')
                stages['http_parse'] += time.perf_counter()-tick
                for span in spans:
                    records.append(_Record(span.message, direction,
                                           _timestamp_for_byte(segs, span.start_offset, assembled.base_seq),
                                           span.start_offset, span=span, stream=stream, stream_id=stream_id))

            # If two messages share a packet timestamp, keep byte order stable.
            # Stable sorting also avoids treating initial SYN times as data times.
            records.sort(key=lambda r: (r.timestamp, r.direction, r.start_offset))
            for j, r in enumerate(records, 1):
                r.message_id = f'{fid}_msg_{j:04d}'
            direction_counts: dict[tuple, int] = {}
            for r in sorted(records, key=lambda r: (r.direction, r.start_offset)):
                direction_counts[r.direction] = direction_counts.get(r.direction, 0) + 1
                r.ordinal = direction_counts[r.direction]
            # Requests/responses are separately sequenced per direction; sorting
            # by packet timestamp could be misleading for out-of-order captures.
            ordered = sorted(records, key=lambda r: (r.direction, r.start_offset))
            if h2_result is None:
                flow_tx, flow_orphan_req, flow_orphan_resp = _pair_requests(ordered, fid)
            else:
                requests = {r.span.stream_id: r for r in records if r.message.is_request}
                flow_tx = 0
                for sid, r in requests.items():
                    r.request_id = f'{fid}_h2_req_{sid}'
                for response in (r for r in records if not r.message.is_request):
                    request = requests.get(response.span.stream_id)
                    if request is not None:
                        response.request_id, response.paired = request.request_id, True
                        if int(response.message.start_line.split(' ', 2)[1]) >= 200 and not request.paired:
                            request.paired = True
                            flow_tx += 1
                flow_orphan_req = sum(not r.paired for r in requests.values())
                flow_orphan_resp = sum(not r.paired for r in records if not r.message.is_request)
            transactions += flow_tx
            orphan_requests += flow_orphan_req
            orphan_responses += flow_orphan_resp
            http_count += len(records)
            if records:
                http_flows += 1

            for record in records:
                src, sport, dst, dport = record.direction
                timestamp = datetime.fromtimestamp(record.timestamp, timezone.utc).isoformat()
                tick = time.perf_counter()
                fields = extract_fields(record.message)
                skip = body_skip_reason(record.message)
                if skip:
                    bodies_skipped[skip] = bodies_skipped.get(skip, 0) + 1
                if len(fields) >= MAX_FIELDS or any(len(value)>MAX_FIELD_LENGTH for _,value in fields):
                    raise AnalysisLimitError('HTTP field limits prevent complete detection')
                stages['field_extraction'] += time.perf_counter()-tick
                fields_extracted += len(fields)
                tick = time.perf_counter()
                source_fields = (http2_evidence_for_fields(record.span, fields) if record.protocol == 'h2'
                                 else evidence_for_fields(record.stream, record.span, fields))
                field_rows, field_map = field_metadata(record.message_id, record.stream_id, fields, source_fields,
                    lambda location: location if include_values else location.split('.', 1)[0])
                for field_row in field_rows:
                    append_evidence('field_evidence', field_row)
                message_evidence = dict(evidence_id=record.message_id,
                    http_message_id=record.message_id, flow_id=fid, stream_id=record.stream_id,
                    http_request_id=record.request_id, protocol=record.protocol,
                    pairing_status=('paired_by_http2_stream_id' if record.protocol == 'h2' else 'paired_best_effort')
                                   if record.paired else 'unpaired',
                    stream_start=record.span.start_offset, stream_end=record.span.end_offset,
                    field_count=len(fields),
                    start_line=safe_http_start_line(record.message.start_line, include_path=include_values))
                if record.protocol == 'h2':
                    message_evidence.update(http2_stream_id=record.span.stream_id,
                        stream_ranges=[{'start': a, 'end': b} for a, b in record.span.stream_ranges],
                        body_framing='http2_data_frames', limitations=list(record.span.limitations),
                        contiguous=False)
                else:
                    message_evidence.update(header_end=record.span.header_end, body_start=record.span.body_start,
                                            body_framing=record.span.body_framing, contiguous=True)
                message_evidence.update(message_metadata(record, session_index))
                append_evidence('http_evidence', message_evidence)
                stages['field_http_evidence'] += time.perf_counter()-tick
                tick = time.perf_counter()
                detections = detect_fields(fields, threshold, include_values,
                                           display_nonsecret_values=display_nonsecret_values)
                if len(detections) >= 10000:
                    raise AnalysisLimitError('Per-message detection limit prevents complete analysis')
                stages['rule_detection'] += time.perf_counter()-tick
                rules_findings += len(detections)
                if field_observer is not None:
                    # In-process only: raw texts are handed to the evaluator, never serialised or retained by the engine.
                    client, server = ((record.direction[:2], record.direction[2:]) if record.message.is_request
                                      else (record.direction[2:], record.direction[:2]))
                    field_observer({
                        'flow_id': fid, 'http_message_id': record.message_id, 'session': session_index,
                        'client': client, 'server': server,
                        'message_type': 'request' if record.message.is_request else 'response',
                        'ordinal': record.ordinal, 'fields': fields, 'rule_detections': detections,
                        'http': {'method': record.message.start_line.split(' ', 1)[0] if record.message.is_request else None,
                                 'content_type': record.message.headers.get('content-type'),
                                 'content_encoding': record.message.headers.get('content-encoding'),
                                 'transfer_encoding': record.message.headers.get('transfer-encoding')},
                        'quality': {**({'stream_gap': 'true'} if flow_gaps else {}),
                                    **({'capture_incomplete': 'true'} if diagnostics.incomplete else {}),
                                    **({'truncated': 'true'} if flow_unterminated else {})}})
                entries = []
                for detected in detections:
                    entry = asdict(detected)
                    # Never export unsalted PII/credential fingerprints.
                    entry.pop('fingerprint', None)
                    entries.append(entry)
                provenance = {
                    'flow_id': fid,
                    'http_message_id': record.message_id,
                    'http_request_id': record.request_id,
                    'http_message_type': 'request' if record.message.is_request else 'response',
                    'timestamp': timestamp,
                    'source_ip': src, 'source_port': sport,
                    'destination_ip': dst, 'destination_port': dport,
                    'http_start_line': safe_http_start_line(record.message.start_line, include_path=include_values),
                }
                if runner is None:
                    publish(provenance, entries, field_map, len(fields))
                else:
                    ticket_seq += 1
                    coverage_row = {
                        'flow_id': fid,
                        'http_message_id': record.message_id,
                        'fields_extracted': len(fields),
                        'index_ranges_by_status': {name: [] for name in
                            ('evaluated', 'excluded_by_policy', 'empty', 'skipped')},
                        'skip_reason_index_ranges': {},
                    }
                    contexts[ticket_seq] = (provenance, entries, coverage_row, field_map, len(fields))
                    quality = {**({'stream_gap': 'true'} if flow_gaps else {}),
                               **({'capture_incomplete': 'true'} if diagnostics.incomplete else {}),
                               **({'truncated': 'true'} if flow_unterminated else {})}
                    runner.add(ticket_seq, fields, quality)
                    ml_coverage.append(coverage_row)
                    drain()
            tick = time.perf_counter()
            flow_summary = {
                'flow_id': fid,
                'endpoints': [{'ip': e[0], 'port': e[1]} for e in endpoints],
                'packets': len(packets),
                'http_messages': len(records),
                'http_transactions': flow_tx,
                'unpaired_requests': flow_orphan_req,
                'unpaired_responses': flow_orphan_resp,
                'stream_gaps': flow_gaps,
                'unterminated_http_messages': flow_unterminated,
                'http_diagnostics': flow_http_diagnostics,
            }
            if _rows is None:
                result_bytes += len(json.dumps(flow_summary,ensure_ascii=False).encode('utf-8'))
                if result_bytes > budget.max_report_bytes:
                    raise AnalysisLimitError('Analysis exceeded configured report budget')
            flow_summaries.append(flow_summary)

            stages['result_aggregation'] += time.perf_counter()-tick
            if sessions_processed % 128 == 0:
                emit('analysing', packets=frames, endpoint_pairs=len(flow_packets),
                     sessions=sessions_processed, http_messages=http_count, findings=len(findings))

    if runner is not None:
        runner.flush()
        drain()
        assert not contexts, 'every message must be released after the final flush'
        # Even when a zero-field ML budget produces no detector calls, publish
        # truthful zero-work progress rather than silently omitting this stage.
        emit('ml_inference', packets=frames, endpoint_pairs=len(flow_packets),
             sessions=sessions_processed, http_messages=http_count,
             findings=len(findings), ml_fields_eligible=runner.eligible,
             ml_fields_evaluated=runner.evaluated,
             ml_fields_skipped=runner.skipped,
             ml_inference_batches=runner.batches,
             ml_characters_evaluated=runner.characters)
        stages['ml_inference'] = runner.seconds
        ml_eligible, ml_evaluated, ml_skipped = runner.eligible, runner.evaluated, runner.skipped
        ml_excluded, ml_empty, ml_seconds, ml_invoked = runner.excluded, runner.empty, runner.seconds, runner.invoked
        ml_labels = {'PERSON_NAME': 0, 'USERNAME': 0, **runner.labels}
        ml_status, ml_ratio = runner.status, runner.coverage_ratio
        ml_skip_reasons, ml_batches = dict(sorted(runner.skip_reasons.items())), runner.batches
        ml_model_inferred, ml_cache_hits, ml_cache_enabled = runner.model_evaluations, runner.cache_hits, runner.prediction_cache_enabled
    else:
        ml_eligible = ml_evaluated = ml_skipped = ml_excluded = ml_empty = ml_batches = 0
        ml_labels, ml_seconds, ml_invoked = {'PERSON_NAME': 0, 'USERNAME': 0}, 0.0, False
        ml_status, ml_ratio, ml_skip_reasons = 'not_requested', None, {}
        ml_model_inferred = ml_cache_hits = 0
        ml_cache_enabled = False

    return {
        'metadata': {
            'engine': 'pcap-pii-engine', 'version': '0.1.0',
            'report_schema_version': '1.1.0',
            'evidence_schema_version': EVIDENCE_VERSION,
            'detection_method': 'rules_plus_bilstm' if ml_detector is not None else 'rules_only',
            'confidence_type': ('separate_rule_heuristic_and_uncalibrated_model_scores'
                                if ml_detector is not None else 'heuristic_not_calibrated'),
            'ml_requested': ml_detector is not None,
            'ml_model_loaded': ml_detector is not None,
            'ml_model_version': model_version,
            'ml_work_limits': ml_budget.public() if ml_detector is not None else None,
            'threshold': threshold, 'raw_values_included': include_values or display_nonsecret_values,
            'finding_value_policy': ('all_original' if include_values else
                'noncredential_original' if display_nonsecret_values else 'masked'),
            'scope': 'unencrypted HTTP/1.x and bounded prior-knowledge HTTP/2 over TCP',
            'analysis_limits': {k:v for k,v in asdict(budget).items() if k in
                                ('max_capture_bytes','max_packets','max_flows','max_tcp_payload_bytes')},
            'analysis_profile': profile,
            'limits_overridden': limits is not None and limits != selected,
            'resource_budgets': {k:v for k,v in asdict(budget).items() if k in
                                 ('max_report_bytes','max_findings','max_memory_bytes')},
        },
        'capture_evidence': {'capture_sha256': diagnostics.capture_sha256,
                             'capture_bytes': diagnostics.capture_bytes,
                             'identity_status': diagnostics.identity_status,
                             'frame_index_origin': 1, 'range_convention': 'zero_based_half_open'},
        'summary': {
            'packets_captured': frames,
            'non_tcp_or_unsupported_packets': ignored,
            'unsupported_packets_by_reason': dict(sorted(skipped_packets.items())),
            'unsupported_packets_hiding_tcp': evidence_loss_packets,
            'packet_dispositions': {'tcp_decoded': frames-ignored, **dict(sorted(skipped_packets.items()))},
            'fragment_diagnostics': decoder.diagnostics,
            'fragment_loss_events': fragment_losses,
            'fragment_datagrams_invalidated_after_emission': invalidated_datagrams,
            'tcp_observed_damage': bool(gaps or evidence_loss_packets or fragment_loss_count),
            'tcp_capture_completeness': 'unknown',
            'http_observed_incomplete': bool(unterminated or bodies_skipped or http2_streams),
            'flows_processed': sessions_processed,
            'endpoint_pairs': len(flow_packets),
            'http_flows': http_flows,
            'http_messages': http_count,
            'http_transactions': transactions,
            'unpaired_requests': orphan_requests,
            'unpaired_responses': orphan_responses,
            'total_data_bytes': bytes_processed,
            'processing_time_seconds': round(time.monotonic() - started, 4),
            'distinct_exposed_locations': len(location_signals),
            'locations_flagged_by_rules': sum(1 for v in location_signals.values() if v & 1),
            'locations_flagged_by_model': sum(1 for v in location_signals.values() if v & 2),
            'locations_flagged_by_both': sum(1 for v in location_signals.values() if v == 3),
            'potential_leaks': len(findings),
            'fields_extracted': fields_extracted,
            'rules_findings': rules_findings,
            'ml_findings': ml_findings,
            'ml_fields_eligible': ml_eligible,
            'ml_fields_evaluated': ml_evaluated,
            'ml_fields_excluded_by_policy': ml_excluded,
            'ml_fields_skipped': ml_skipped,
            'ml_fields_skipped_by_reason': ml_skip_reasons,
            'ml_skip_reasons': {('ml_field_path_too_long' if k == 'location_too_long' else 'ml_' + k): v
                                for k, v in ml_skip_reasons.items()},
            'ml_inference_complete': (ml_skipped == 0 if ml_detector is not None else None),
            'ml_inference_invoked': ml_invoked,
            'ml_inference_batches': ml_batches,
            'ml_coverage_status': ml_status,
            'ml_coverage_ratio': ml_ratio,
            'ml_batches': ml_batches,
            # ml_fields_evaluated = ml_fields_model_inferred (unique neural evaluations) + ml_prediction_cache_hits
            'ml_fields_model_inferred': ml_model_inferred,
            'ml_prediction_cache_hits': ml_cache_hits,
            'ml_prediction_cache_enabled': ml_cache_enabled,
            'ml_fields_empty': ml_empty,
            'ml_predictions_by_label': ml_labels,
            'ml_processing_time_seconds': ml_seconds,
            'ml_invoked': ml_invoked,
            'ml_inference_failed': False,
            'ml_incomplete': ml_skipped > 0,
            'stream_gaps': gaps,
            'tcp_unsafe_stream_reasons': dict(sorted(unsafe_tcp_reasons.items())),
            'unterminated_http_messages': unterminated,
            'http_incomplete_streams': unterminated,
            'http_uncertain_streams': http_uncertain_streams,
            'http2_streams_not_decoded': http2_streams,  # legacy diagnostic count, not a stream-ID census
            'http2_connections_decoded': http2_connections_decoded,
            'http2_messages_decoded': http2_messages,
            'tls_streams_not_inspected': tls_streams,
            'http_bodies_not_inspected': sum(bodies_skipped.values()),
            'http_bodies_not_inspected_by_reason': dict(sorted(bodies_skipped.items())),
            'capture_truncated_records': diagnostics.truncated_records,
            'capture_malformed_records': diagnostics.malformed_records,
            'capture_unsupported_packet_records': diagnostics.unsupported_packet_records,
            'analysis_incomplete': diagnostics.incomplete or gaps > 0 or unterminated > 0 or ml_skipped > 0
                                   or evidence_loss_packets > 0 or fragment_loss_count > 0 or bool(bodies_skipped) or http2_streams > 0,
        },
        'flows': flow_summaries, 'findings': findings, 'ml_field_coverage': ml_coverage,
        **evidence_rows,
        'limitations': [
            'Encrypted HTTPS payloads cannot be inspected without decryption',
            'IP fragments are reassembled under bounded conservative policies; ID reuse and unobserved TCP lifecycle remain ambiguous',
            'Plaintext HTTP/2 requires a client preface and optional HPACK dependency; unsupported states stop conservatively; HTTP/3 and TLS are not decoded',
            'HTTP/1.x request-response pairing is best-effort (direction, stream order, packet timing)',
            ('Experimental BiLSTM enabled: model scores are uncalibrated; no real-traffic precision/recall established'
             if ml_detector is not None else 'Rules only; optional contextual ML is not enabled'),
            *(['Headers and obvious credential/contact fields are excluded from ML and still evaluated by rules']
              if ml_detector is not None else []),
            *(['ML processing limits skipped eligible fields: hybrid analysis is incomplete']
              if ml_skipped else []),
            'TCP is buffered until EOF under explicit budgets; large results should use analyze_to_report',
            'No SYN/FIN does not prove capture completeness; analysis_incomplete flags observed damage',
            'Findings mean possible PII exposure, not proof of exfiltration',
            *(['Capture corruption/truncation or missing TCP data: analysis is incomplete']
              if diagnostics.incomplete or gaps > 0 else []),
            *(['Some packets (IP fragments, IPv6 extension headers or truncated packets) may carry TCP data that was not analysed']
              if evidence_loss_packets else []),
            *(['Some HTTP bodies (unsupported or corrupt Content-Encoding) were present but not inspected']
              if bodies_skipped else []),
            *(['An HTTP message was unterminated at the end of a stream (truncated or ambiguous framing); its content was not analysed']
              if unterminated else []),
        ],
    }


def analyze(path: str | Path, threshold: float = 0.8, include_values: bool = False,
            *, limits: AnalysisLimits | None = None, profile: str = 'standard',
            display_nonsecret_values: bool = False,
            progress=None, timings=None,
            ml_detector: ContextualPIIDetector | None = None,
            ml_budget: 'MLWorkBudget | str | None' = None,
            ml_work_budget: 'LegacyMLWorkBudget | None' = None,
            field_observer=None, disposition_observer=None) -> dict:
    """Compatible in-memory report API; use analyze_to_report for large outputs."""
    from .reporting import ReportLimitError
    budget = limits if limits is not None else AnalysisLimits.for_profile(profile)
    if not isinstance(budget, AnalysisLimits):
        raise TypeError("limits must be AnalysisLimits")
    guard = _MemoryGuard(budget)
    try:
        report = _analyze(path, threshold, include_values, limits=limits, profile=profile,
                          display_nonsecret_values=display_nonsecret_values,
                          progress=progress, timings=timings, ml_detector=ml_detector, ml_budget=ml_budget, ml_work_budget=ml_work_budget,
                          field_observer=field_observer, disposition_observer=disposition_observer, _memory_guard=guard)
        budget = limits if limits is not None else AnalysisLimits.for_profile(profile)
        _check_memory(budget, guard, "report_budget")
        # Include containers, metadata and UTF-8 encoding without a giant string.
        total = 0
        for chunk in json.JSONEncoder(ensure_ascii=False,allow_nan=False).iterencode(report):
            total += len(chunk.encode('utf-8'))
            if total > budget.max_report_bytes:
                raise ReportLimitError('Complete report exceeds configured byte budget')
        _check_memory(budget, guard, 'report_complete')
        if progress is not None:
            progress(dict(stage='complete', **report['summary']))
        return report
    except ReportLimitError as exc:
        raise AnalysisLimitError('Analysis exceeded configured report byte budget') from exc
    except MemoryError as exc:
        raise AnalysisLimitError('Analysis exhausted process memory budget') from exc


def analyze_to_report(path: str | Path, target: str | Path, threshold: float = 0.8,
                      include_values: bool = False, *, limits: AnalysisLimits | None = None,
                      profile: str = 'standard', overwrite: bool = False,
                      display_nonsecret_values: bool = False,
                      progress=None, timings=None, row_observer=None, encoded_row_observer=None,
                      row_storage_factory=None,
                      ml_detector: ContextualPIIDetector | None = None,
                      ml_budget: 'MLWorkBudget | str | None' = None,
            ml_work_budget: 'LegacyMLWorkBudget | None' = None,
                      field_observer=None, disposition_observer=None) -> dict:
    """Bounded disk-backed results, atomic JSON publication, small receipt.

    Temporary results stay private next to target and are removed on success or
    failure. The receipt omits findings/flows; the complete arrays are in target.
    Progress callbacks are synchronous and contain no payload. Raise to cancel
    before publication; complete is a non-cancellable notification.
    ``encoded_row_observer(kind, row, json_text)`` may reuse the exact spooled
    representation for indexing. Observers must not mutate rows.
    ``row_storage_factory`` lets dashboard scans use their SQLite index as
    the only row spool; the standalone CLI output stays unchanged.
    """
    from .reporting import ReportSpool, ReportLimitError, write_private_report
    source, output = Path(path), Path(target)
    if source.resolve() == output.resolve():
        raise ValueError('Output report must not be the input capture file')
    if not overwrite and (output.exists() or output.is_symlink()):
        raise FileExistsError('Output already exists (use --overwrite explicitly)')
    selected = AnalysisLimits.for_profile(profile)
    budget = limits if limits is not None else selected
    if not isinstance(budget,AnalysisLimits):
        raise TypeError('limits must be AnalysisLimits')
    guard = _MemoryGuard(budget)
    clock=time.monotonic()
    try:
        storage = (ReportSpool(output.parent, budget.max_report_bytes,
                               row_observer=row_observer,
                               encoded_row_observer=encoded_row_observer)
                   if row_storage_factory is None else row_storage_factory(budget.max_report_bytes))
        with storage as rows:
            report = _analyze(source,threshold,include_values,limits=budget,profile=profile,
                              display_nonsecret_values=display_nonsecret_values,
                              progress=progress,_rows=rows,timings=timings,ml_detector=ml_detector,ml_budget=ml_budget, ml_work_budget=ml_work_budget,
                              field_observer=field_observer,disposition_observer=disposition_observer,_memory_guard=guard)
            row_names = ('flows', 'findings', 'ml_field_coverage') + EVIDENCE_ARRAYS
            for name in row_names:
                report[name] = []
            _check_memory(budget, guard, "writing_report")
            if progress is not None:
                progress(dict(stage='writing_report',elapsed_seconds=time.monotonic()-clock,
                              **report['summary']))
            tick=time.perf_counter()
            write_private_report(report,output,overwrite=overwrite,max_bytes=budget.max_report_bytes,
                                 row_sources={name: getattr(rows, name).iter_json() for name in row_names},
                                 before_publish=lambda: guard.check('report_publication'))
            if timings is not None:
                timings['report_write']=time.perf_counter()-tick
        receipt={k:v for k,v in report.items() if k not in row_names}
        receipt['output_bytes']=output.stat().st_size
        receipt['output_path']=str(output)
        if progress is not None:
            try:
                progress(dict(stage='complete',elapsed_seconds=time.monotonic()-clock,
                              **report['summary']))
            except Exception:
                # Publication already succeeded; observer failure cannot undo it.
                receipt['progress_notification_failed'] = True
        return receipt
    except ReportLimitError as exc:
        raise AnalysisLimitError('Analysis exceeded configured report byte budget') from exc
    except MemoryError as exc:
        raise AnalysisLimitError('Analysis exhausted process memory budget') from exc
