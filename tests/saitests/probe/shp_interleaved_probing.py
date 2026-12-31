"""Two-stage shared-headroom probing for Mellanox."""
import os

from headroom_pool_probing import HeadroomPoolProbing
from lower_bound_probing_algorithm import LowerBoundProbingAlgorithm
from probing_observer import ProbingObserver
from probing_result import ThresholdResult
from threshold_point_probing_algorithm import ThresholdPointProbingAlgorithm
from threshold_range_probing_algorithm import ThresholdRangeProbingAlgorithm
from upper_bound_probing_algorithm import UpperBoundProbingAlgorithm


class _TwoStageExecutor:
    """After draining the buffer, restore measured XOFF occupancy before replaying retained headroom."""

    def __init__(self, probe, executor, xoff=0):
        self.probe, self.executor, self.xoff = probe, executor, xoff
        self._prepared = False
        self._requested = 0

    def prepare(self, src, dst):
        self._prepared = False
        self.executor.prepare(src, dst)
        for packets in (self.probe.xoff_packets, self.probe.extra_packets):
            for (port, pg), count in packets.items():
                if count:
                    self.probe.buffer_ctrl.send_traffic(port, dst, count, auto_restore=False, pg=pg)
        self._prepared = True

    def check(self, src, dst, value, attempts=1, drain_buffer=True, iteration=0, **keys):
        previous = None
        for _ in range(attempts):
            if drain_buffer and not self._prepared:
                self.prepare(src, dst)
            self._prepared = False
            # Point probing can start below the already restored XOFF baseline.
            previous_total = 0 if drain_buffer else self._requested
            total = previous_total + value
            count = max(0, total - self.xoff) - max(0, previous_total - self.xoff)
            self._requested = total
            success, detected = self.executor.check(
                src, dst, count, attempts=1, drain_buffer=False, iteration=iteration, **keys)
            if not success or (previous is not None and previous != detected):
                return False, False
            previous = detected
        return previous is not None, bool(previous)


class ShpInterleavedProbing(HeadroomPoolProbing):
    """Use two-stage scheduling and replay with inherited traffic setup and capacity validation."""

    def _probe_threshold(self, target, index, src, dst, keys, initial, pool_size, lower_start=None):
        configs = self._get_observer_configs(target, index)
        phases = ('upper', 'lower', 'range', 'point') if self.ENABLE_PRECISE_DETECTION else (
            'upper', 'lower', 'range')
        observers = {phase: ProbingObserver(name=f"pg{index}_{target}_{phase}",
                     iteration_prefix=f"{index + 1}.{target}.{phase}", verbose=True,
                     observer_config=configs[phase]) for phase in phases}
        options = {'counter_mode': self.ingress_drop_counter_mode} if target == 'ingress_drop' else {}
        xoff = self.xoff_packets[src, keys['pg']] if target == 'ingress_drop' else 0
        executors = {phase: _TwoStageExecutor(self, self.create_executor(
            target, observer, f"pg{index}_{target}_{phase}", **options), xoff)
            for phase, observer in observers.items()}
        elapsed = 0.0
        upper, duration = UpperBoundProbingAlgorithm(
            executors['upper'], observers['upper'], verification_attempts=1
        ).run(src, dst, initial, pool_size=pool_size, **keys)
        elapsed += duration
        if upper is None:
            return None, elapsed, f"{target} upper bound failure"
        ProbingObserver.console(f"  {target} Upper bound = {upper}")
        lower, duration = LowerBoundProbingAlgorithm(
            executors['lower'], observers['lower'], verification_attempts=1
        ).run(src, dst, upper, start_value=lower_start, **keys)
        elapsed += duration
        if lower is None:
            return None, elapsed, f"{target} lower bound failure"
        ProbingObserver.console(f"  {target} Lower bound = {lower}")
        lower, upper, duration = ThresholdRangeProbingAlgorithm(
            executors['range'], observers['range'], precision_target_ratio=self.PRECISION_TARGET_RATIO,
            verification_attempts=2, enable_precise_detection=self.ENABLE_PRECISE_DETECTION,
            precise_detection_range_limit=self.PRECISE_DETECTION_RANGE_LIMIT
        ).run(src, dst, lower, upper, **keys)
        elapsed += duration
        if lower is None:
            return None, elapsed, f"{target} range failure"
        ProbingObserver.console(f"  {target} Range = [{lower}, {upper}]")
        threshold = lower
        if self.ENABLE_PRECISE_DETECTION and upper - lower <= self.PRECISE_DETECTION_RANGE_LIMIT:
            point, _, duration = ThresholdPointProbingAlgorithm(
                executors['point'], observers['point'], verification_attempts=1,
                step_size=self.POINT_PROBING_STEP_SIZE
            ).run(src, dst, lower, upper, **keys)
            elapsed += duration
            if point is not None:
                threshold = point
                ProbingObserver.console(f"  {target} Precise point = {threshold}")
        return threshold, elapsed, None

    def probe(self):
        self.xoff_packets, self.extra_packets = {}, {}
        results = []
        elapsed = 0.0
        pool_packets = self.get_pool_size() // self.probe_cells_per_packet
        flows = list({(src, config.dst_port.port_id, keys): config
                      for (src, _, keys), config in self.stream_mgr.flows.items()}.items())
        limit = os.environ.get('pgnumlmt', '')
        try:
            for target in ('pfc_xoff', 'ingress_drop'):
                initial = pool_packets
                for index, ((src, dst, frozen_keys), config) in enumerate(flows):
                    if limit.isdigit() and index + 1 > int(limit):
                        ProbingObserver.console(f"Reached PG limit ({limit}), terminating {target}")
                        break
                    keys = dict(frozen_keys)
                    pg = keys['pg']
                    self.cnt_pg_idx = pg + 2
                    if target == 'ingress_drop' and (src, pg) not in self.xoff_packets:
                        ProbingObserver.console(f"Skipping src={src} PG{pg}: PFC XOFF probing did not succeed")
                        self.buffer_ctrl.drain_buffer([dst])
                        continue
                    start = self.xoff_packets[src, pg] - 1 if target == 'ingress_drop' else None
                    point, duration, error = self._probe_threshold(
                        target, index, src, dst, keys, initial, pool_packets, lower_start=start)
                    elapsed += duration
                    if error:
                        ProbingObserver.console(f"Skipping src={src} PG{pg}: {error}")
                        self.buffer_ctrl.drain_buffer([dst])
                        continue
                    initial = point
                    if target == 'pfc_xoff':
                        self.xoff_packets[src, pg] = point
                        self.buffer_ctrl.persist_buffer_occupancy(src, dst, point, **keys)
                        ProbingObserver.console(f"src={src} PG{pg} XOFF={point} packets")
                    else:
                        xoff = self.xoff_packets[src, pg]
                        headroom = point - xoff
                        margin = 0 if self.ingress_drop_counter_mode in ('pg_drop', 'port_buffer_drop') else (
                            self.POINT_PROBING_STEP_SIZE)
                        self.buffer_ctrl.persist_buffer_occupancy(src, dst, point - margin, **keys)
                        self.extra_packets[src, pg] = max(0, point - margin - xoff)
                        results.append({'pg_index': index, 'src_port_id': src, 'dst_port_id': dst,
                                        'pg': pg, 'dscp': config.dscp, 'pfc_xoff_threshold': xoff,
                                        'ingress_drop_threshold': point, 'headroom': headroom})
                        ProbingObserver.console(f"src={src} PG{pg} Headroom = {point} - {xoff} = {headroom}")
            total = sum(result['headroom'] for result in results)
            ProbingObserver.console(f"PGs probed: {len(results)}/{len(flows)}; total headroom={total} packets")
            for result in results:
                ProbingObserver.console(str(result))
            ProbingObserver.console(f"Total probing time: {elapsed:.1f} seconds")
            measured = ThresholdResult.from_bounds(total, total) if len(results) == len(flows) else (
                ThresholdResult.failed())
            ProbingObserver.report_probing_result('Headroom Pool', measured, unit='pkt')
            return measured
        finally:
            self.buffer_ctrl.drain_buffer(self.stream_mgr.get_port_ids('dst'))
