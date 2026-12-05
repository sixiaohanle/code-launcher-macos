"""Exercise the same-egress relay gate without touching the live network."""

import importlib.util
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from unittest.mock import Mock, call, patch


SOURCE = Path(__file__).resolve().parents[1] / "src" / "ccg_gate.py"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
spec = importlib.util.spec_from_file_location("same_exit_gate_test", SOURCE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
import ccg_guard


class SameExitGateTests(unittest.TestCase):
    def setUp(self):
        gate.stop_event.clear()
        gate.safe_event.clear()
        gate.route_changed.clear()
        gate.active_pairs.clear()
        self.state = patch.multiple(
            gate, same_exit_route_ports={"hy2": 19198, "reality": 19201, "tls": 19202},
            selected_route=None, failed_route=None, route_generation=100,
            proof_valid_until=0.0, transport_checked_wall=0.0, dns_observation=None,
        )
        self.state.start()
        self.clock = patch.object(gate.time, "monotonic", return_value=1000.0).start()
        self.load_state = patch.object(gate, "load_state", return_value={}).start()
        self.session = patch.object(gate, "live_session", return_value={"session_id": "session1"}).start()
        self.measure = patch("dns_probe.measure", side_effect=lambda *args, **kwargs: {
            "status": "verified", "checked_at": time.time(), "resolvers": [{"ip": "1.1.1.1"}]}).start()
        self.addCleanup(patch.stopall)
        self.addCleanup(gate.safe_event.clear)
        self.addCleanup(gate.active_pairs.clear)

    def select(self, route):
        gate.selected_route = route
        gate.proof_valid_until = 1030.0
        gate.transport_checked_wall = time.time()
        gate.safe_event.set()

    def prove_dns(self, route, session_id="session1"):
        gate.dns_observation = ((route, gate.route_generation), session_id,
                                {"status": "verified", "checked_at": time.time(), "resolvers": [{"ip": "1.1.1.1"}]}, 1600.0)

    def control(self, request):
        client = Mock()
        client.recv.return_value = request
        gate.handle_control(client)
        return client.sendall.call_args.args[0]

    def test_startup_does_not_probe_backups_when_primary_is_healthy(self):
        with patch.object(gate, "run_guard", return_value=(True, "")) as guard:
            self.assertEqual(gate.same_exit_probe_cycle(), 10)
        self.assertEqual(guard.call_args_list, [
            call("--probe", 14, "hy2"), call("--fast", 5, "hy2"),
        ])
        self.assertEqual(self.control(b"ROUTE\n"), b"OK\thy2\t101\n")

    def test_backup_with_failed_fast_check_is_never_selected(self):
        def verify(mode, _timeout, route):
            return (True, "") if mode == "--probe" and route != "hy2" else (False, "policy changed")

        with patch.object(gate, "run_guard", side_effect=verify) as guard:
            self.assertEqual(gate.same_exit_probe_cycle(), 2)
        self.assertCountEqual(guard.call_args_list, [
            call("--probe", 14, "hy2"), call("--probe", 14, "reality"),
            call("--fast", 5, "reality"), call("--probe", 14, "tls"), call("--fast", 5, "tls"),
        ])
        self.assertEqual(self.control(b"ROUTE\n"), b"BLOCK\n")

    def test_fast_backup_wins_while_slow_backup_is_in_flight(self):
        for slow_route, winner in (("reality", "tls"), ("tls", "reality")):
            with self.subTest(winner=winner):
                slow_started = threading.Event()
                release_slow = threading.Event()
                slow_returned = threading.Event()
                slow_worker = []

                def verify(_mode, _timeout, route):
                    if route == "hy2":
                        return False, "unreachable"
                    if route == slow_route:
                        slow_worker.append(threading.current_thread())
                        slow_started.set()
                        release_slow.wait(3)
                        slow_returned.set()
                    else:
                        slow_started.wait(3)
                    return True, ""

                with patch.object(gate, "run_guard", side_effect=verify) as guard:
                    try:
                        new_generation = gate.route_generation + 1
                        self.assertEqual(gate.same_exit_probe_cycle(), 10)
                        self.assertFalse(slow_returned.is_set())
                        self.assertEqual(gate.route_snapshot(), (winner, new_generation))
                        with gate.route_state_lock:
                            gate.revoke_selected_route_locked("active backup failed while another was still probed")
                        self.assertEqual(gate.same_exit_probe_cycle(), 2)
                        self.assertEqual(guard.call_args_list.count(call("--probe", 14, slow_route)), 1)
                    finally:
                        release_slow.set()
                        for worker in slow_worker:
                            worker.join(3)
                self.assertIsNone(gate.route_snapshot())
                self.assertNotIn(call("--fast", 5, slow_route), guard.call_args_list)

    def test_backup_proof_cannot_reopen_an_expired_or_older_generation(self):
        for route, proved_at, generation in (("tls", 970, 100), ("reality", 1000, 99)):
            with self.subTest(route=route):
                proof = gate.CandidateProof(route, generation, gate.candidate_session(), proved_at, time.time(),
                                            self.measure(), 1600.0)
                self.assertFalse(gate.select_dedicated_candidate(proof))
                self.assertIsNone(gate.route_snapshot())

    def test_working_backup_stays_selected_until_failure(self):
        self.select("tls")
        self.prove_dns("tls")
        with patch.object(gate, "run_guard", return_value=(True, "")) as guard:
            gate.same_exit_probe_cycle()
        guard.assert_called_once_with("--renew", 18, "tls")
        self.assertEqual(gate.route_snapshot(), ("tls", 100))

    def test_all_failed_routes_leave_gate_closed(self):
        with patch.object(gate, "run_guard", return_value=(False, "unreachable")) as guard:
            self.assertEqual(gate.same_exit_probe_cycle(), 2)
        self.assertCountEqual(guard.call_args_list, [call("--probe", 14, route)
                                               for route in ("hy2", "reality", "tls")])
        self.assertEqual(self.control(b"STATE"), b"BLOCK\n")
        self.assertEqual(self.control(b"ROUTE"), b"BLOCK\n")

    def test_failed_active_proof_revokes_sockets_before_trying_another_line(self):
        self.select("hy2")
        self.prove_dns("hy2")
        client, upstream = Mock(), Mock()
        gate.active_pairs.add((client, upstream))
        with patch.object(gate, "run_guard", return_value=(False, "wrong egress")) as guard:
            self.assertEqual(gate.same_exit_probe_cycle(), 0)
        guard.assert_called_once_with("--renew", 18, "hy2")
        client.close.assert_called_once()
        upstream.close.assert_called_once()
        self.assertEqual(gate.route_generation, 101)
        self.assertIsNone(gate.route_snapshot())
        with patch.dict(gate.same_exit_route_ports, {"hy2": 19198, "reality": 19201}, clear=True), \
             patch.object(gate, "run_guard", return_value=(True, "")) as recover:
            self.assertEqual(gate.same_exit_probe_cycle(), 10)
        self.assertEqual(recover.call_args_list, [
            call("--probe", 14, "reality"), call("--fast", 5, "reality"),
        ])
        self.assertEqual(gate.route_snapshot(), ("reality", 102))

    def test_failed_route_is_skipped_only_for_one_recovery_pass(self):
        gate.failed_route = "reality"
        with patch.object(gate, "run_guard", return_value=(False, "unreachable")) as guard:
            self.assertEqual(gate.same_exit_probe_cycle(), 2)
            self.assertEqual(gate.same_exit_probe_cycle(), 2)
        self.assertCountEqual(guard.call_args_list, [call("--probe", 14, route) for route in
            ("hy2", "tls", "hy2", "reality", "tls")])

    def test_slow_renewal_cannot_reopen_expired_route(self):
        self.select("hy2")
        self.prove_dns("hy2")
        self.clock.return_value = 1027.0
        def late_success(mode, budget, route):
            self.assertEqual((mode, budget, route), ("--renew", 3.0, "hy2"))
            self.clock.return_value = 1030.1
            return True, ""
        with patch.object(gate, "run_guard", side_effect=late_success):
            self.assertEqual(gate.same_exit_probe_cycle(), 0)
        self.assertIsNone(gate.route_snapshot())

    def test_expiry_closes_sockets_and_rejects_a_late_fast_success(self):
        self.select("hy2")
        snapshot = gate.route_snapshot()
        client, upstream = Mock(), Mock()
        gate.active_pairs.add((client, upstream))
        self.clock.return_value = 1030.0
        self.assertEqual(self.control(b"STATE"), b"BLOCK\n")
        self.assertFalse(gate.apply_selected_fast_probe(snapshot, True, ""))
        self.assertEqual(self.control(b"ROUTE"), b"BLOCK\n")
        client.close.assert_called_once()
        upstream.close.assert_called_once()

    def test_dns_result_is_limited_to_the_verified_route_and_session(self):
        self.select("hy2")
        result = {"status": "verified", "resolvers": [{"ip": "1.1.1.1"}]}
        self.prove_dns("hy2")
        with patch.object(gate, "live_session", return_value={"session_id": "session1"}) as session:
            self.assertEqual(json.loads(self.control(b"DNS"))["resolvers"], result["resolvers"])
            session.return_value = {"session_id": "new-session"}
            self.assertEqual(json.loads(self.control(b"DNS"))["status"], "checking")
            session.return_value = {"session_id": "session1"}
            with gate.route_state_lock:
                gate.revoke_selected_route_locked("test route change")
            self.assertEqual(json.loads(self.control(b"DNS")), {})
            self.select("reality")
            observation = json.loads(self.control(b"DNS"))
            self.assertEqual(observation, {"status": "checking", "route": "reality", "generation": 101})

    def test_cold_start_waits_for_dns_without_starving_its_own_probe(self):
        def measure(port, tls, expected_ip, *, still_valid):
            self.assertEqual(self.control(b"STATE"), b"BLOCK\n")
            self.assertEqual(self.control(b"ROUTE"), b"BLOCK\n")
            self.assertEqual(json.loads(self.control(b"PROGRESS")), {"stage": "dns"})
            self.assertEqual(port, 19198)
            self.assertTrue(still_valid())
            return {"status": "verified", "checked_at": time.time(), "resolvers": [{"ip": "1.1.1.1"}]}
        self.measure.side_effect = measure
        with patch.object(gate, "application_access", return_value=False) as user_access, \
             patch.object(gate, "run_guard", return_value=(True, "")):
            self.assertEqual(gate.same_exit_probe_cycle(), 10)
            user_access.assert_not_called()
        self.assertEqual(self.control(b"STATE"), b"OK\n")
        self.session.return_value = {"session_id": "new-session"}
        self.assertEqual(self.control(b"STATE"), b"BLOCK\n")

    def test_temporary_dns_failure_cannot_extend_proof_and_expiry_closes_streams(self):
        self.select("hy2")
        self.prove_dns("hy2")
        gate.proof_valid_until = 2000.0
        self.clock.return_value = 1599.0
        pair = Mock(), Mock()
        gate.active_pairs.add(pair)
        with patch.object(gate.stop_event, "wait", side_effect=[False, True]), \
             patch("dns_probe.measure", return_value={"status": "unavailable"}):
            gate.dns_monitor({})
        self.assertEqual(self.control(b"STATE"), b"OK\n")
        self.assertEqual(gate.dns_observation[3], 1600.0)
        pair[0].close.assert_not_called()
        self.clock.return_value = 1600.0
        self.assertEqual(self.control(b"STATE"), b"BLOCK\n")
        pair[0].close.assert_called_once()
        pair[1].close.assert_called_once()
        self.assertEqual(json.loads(self.control(b"DNS")), {})
        self.assertEqual(self.control(b"ROUTE"), b"BLOCK\n")
        with patch.object(gate, "run_guard", return_value=(True, "")):
            gate.same_exit_probe_cycle()
        self.assertIn(gate.selected_route, ("reality", "tls"))

    def test_transport_proof_expires_while_monotonic_clock_sleeps(self):
        self.select("hy2")
        self.prove_dns("hy2")
        with patch.object(gate.time, "time", return_value=gate.transport_checked_wall + 31):
            self.assertIsNone(gate.route_snapshot("session1"))
            self.assertIsNone(gate.selected_route)

    def test_dns_proof_does_not_survive_sleep_or_clock_rollback(self):
        for elapsed in (601, -60):
            with self.subTest(elapsed=elapsed):
                self.select("hy2")
                self.prove_dns("hy2")
                wall = gate.dns_observation[2]["checked_at"]
                with patch.object(gate.time, "time", return_value=wall + elapsed):
                    gate.transport_checked_wall = wall + elapsed  # Keep just the DNS proof stale.
                    self.assertEqual(self.control(b"STATE"), b"BLOCK\n")

    def test_candidate_waiting_for_dns_can_lose_to_a_slow_started_backup(self):
        dns_started = threading.Event()
        release = threading.Event()
        workers = []
        def observe(port, tls, expected_ip, *, still_valid):
            if port == 19198:
                workers.append(threading.current_thread())
                dns_started.set()
                release.wait(2)
            else:
                self.assertTrue(dns_started.wait(1))
                self.assertEqual(json.loads(self.control(b"PROGRESS")), {"stage": "backup"})
            return {"status": "verified", "checked_at": time.time(), "resolvers": [{"ip": "1.1.1.1"}]}
        self.measure.side_effect = observe
        with patch.object(gate, "PRIMARY_HEAD_START", 0), patch.object(gate, "run_guard", return_value=(True, "")):
            try:
                self.assertEqual(gate.same_exit_probe_cycle(), 10)
                winner = gate.selected_route
                self.assertIn(winner, ("reality", "tls"))
                self.assertEqual(gate.dns_observation[0], (winner, 101))
            finally:
                release.set()
                for worker in workers:
                    worker.join(2)
            self.assertEqual(gate.route_snapshot("session1"), (winner, 101))

    def test_new_session_cannot_renew_or_query_previous_session_route(self):
        self.select("tls")
        self.prove_dns("tls")
        self.session.return_value = {"session_id": "new-session", "probe_token": "new-ticket"}
        self.assertEqual(self.control(b"ROUTE"), b"BLOCK\n")
        with patch.object(gate, "run_guard", return_value=(True, "")) as guard:
            self.assertEqual(gate.same_exit_probe_cycle(), 10)
        self.assertNotIn(call("--renew", 18, "tls"), guard.call_args_list)
        self.assertEqual(gate.route_snapshot("new-session"), ("hy2", 102))
        self.assertIsNone(gate.route_snapshot("session1"))

    def test_session_change_during_transport_renewal_discards_its_result(self):
        self.select("tls")
        self.prove_dns("tls")
        def late_success(*_):
            self.session.return_value = {"session_id": "another-session"}
            return True, ""
        with patch.object(gate, "run_guard", side_effect=late_success):
            self.assertEqual(gate.same_exit_probe_cycle(), 0)
        self.assertIsNone(gate.selected_route)
        self.assertEqual(gate.proof_valid_until, 0)

    def test_missing_active_proof_releases_old_protocol_for_recovery(self):
        self.select("hy2")
        self.assertIsNone(gate.dns_observation)
        with patch.object(gate, "run_guard", return_value=(True, "")):
            self.assertEqual(gate.same_exit_probe_cycle(), 10)
        self.assertIn(gate.selected_route, ("reality", "tls"))
        self.assertEqual(gate.dns_observation[0], (gate.selected_route, 102))

    def test_wrong_ip_and_missing_dns_cannot_be_combined_with_another_transport(self):
        def transport(mode, budget, route):
            return route != "tls", "test"
        def observe(port, *args, **kwargs):
            self.assertNotEqual(port, 19202)
            return {"status": "exit_mismatch" if port == 19198 else "unavailable"}
        self.measure.side_effect = observe
        with patch.object(gate, "run_guard", side_effect=transport):
            self.assertEqual(gate.same_exit_probe_cycle(), 2)
        self.assertEqual(self.control(b"STATE"), b"BLOCK\n")
        self.assertIsNone(gate.dns_observation)

    def test_cancelled_or_rotated_probe_token_cannot_commit(self):
        self.session.return_value = {"session_id": "session1", "probe_token": "new"}
        for session in (("session1", "prior"), ("old", "new")):
            proof = gate.CandidateProof("hy2", 100, session, 1000, time.time(), self.measure(), 1600)
            self.assertFalse(gate.select_dedicated_candidate(proof))
        self.assertIsNone(gate.selected_route)

    def test_missing_dns_proof_blocks_application_relay_and_launch_check(self):
        self.select("hy2")
        client = Mock()
        client.recv.return_value = b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n"
        with patch.object(gate, "application_access", return_value=True), \
             patch.object(gate, "run_dedicated_fast_check", return_value=(True, "")), \
             patch.object(gate.socket, "create_connection") as connect:
            gate.relay(client, ("127.0.0.1", 9999))
            connect.assert_not_called()
            self.assertIn(b"503 Dedicated DNS unverified", client.sendall.call_args.args[0])
            self.assertTrue(self.control(b"CHECK").startswith(b"BLOCK"))

    def test_authenticated_dns_exit_mismatch_revokes_active_route(self):
        self.select("hy2")
        self.prove_dns("hy2", "current")
        self.clock.return_value = 1399.0
        gate.proof_valid_until = 1600.0
        downstream, upstream = Mock(), Mock()
        gate.active_pairs.add((downstream, upstream))
        with patch.object(gate.stop_event, "wait", side_effect=[False, True]), \
             patch.object(gate, "live_session", return_value={"session_id": "current"}), \
             patch("dns_probe.measure", return_value={"status": "exit_mismatch"}):
            gate.dns_monitor({})
        self.assertEqual(self.control(b"STATE"), b"BLOCK\n")
        downstream.close.assert_called_once()
        upstream.close.assert_called_once()

    def test_check_never_returns_success_for_a_changed_generation(self):
        self.select("hy2")

        def validate(*args):
            with gate.route_state_lock:
                gate.revoke_selected_route_locked("changed during full check")
                self.select("reality")
            return True, ""

        with patch.object(gate, "application_access", return_value=True), \
             patch.object(gate, "run_dedicated_fast_check", side_effect=validate) as guard:
            self.assertTrue(self.control(b"CHECK").startswith(b"BLOCK\t"))
        guard.assert_called_once_with("hy2", 6)

    def test_check_reuses_only_a_proof_valid_for_the_live_authorized_route(self):
        self.select("hy2")
        self.prove_dns("hy2")
        with patch.object(gate, "application_access", return_value=True) as access, \
             patch.object(gate, "run_dedicated_fast_check", return_value=(True, "")) as check, \
             patch.object(gate, "run_guard") as subprocess_guard:
            self.assertEqual(self.control(b"CHECK"), b"OK\n")
            self.assertEqual(gate.proof_valid_until, 1030.0)
            self.assertEqual(access.call_count, 2)
            check.assert_called_once_with("hy2", 6)
            subprocess_guard.assert_not_called()
            self.clock.return_value = 1030.0
            self.assertTrue(self.control(b"CHECK").startswith(b"BLOCK\t"))
            self.assertEqual(check.call_count, 1)

    def test_check_rejects_permission_loss_during_live_policy_check(self):
        self.select("hy2")
        with patch.object(gate, "application_access", side_effect=[True, False]), \
             patch.object(gate, "run_dedicated_fast_check", return_value=(True, "")):
            self.assertTrue(self.control(b"CHECK").startswith(b"BLOCK\t"))

    def test_legacy_check_still_uses_its_original_validator(self):
        gate.safe_event.set()
        with patch.object(gate, "same_exit_route_ports", {}), \
             patch.object(gate, "application_access", return_value=True), \
             patch.object(gate, "run_guard", return_value=(True, "")) as guard:
            self.assertEqual(self.control(b"CHECK"), b"OK\n")
        guard.assert_called_once_with("--check", 32)

    def test_relay_registers_both_sockets_before_writing_to_the_fixed_port(self):
        self.select("reality")
        self.prove_dns("reality")
        client, upstream = Mock(), Mock()
        client.recv.return_value = b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n"

        def sent(data):
            self.assertIn((client, upstream), gate.active_pairs)
            self.assertTrue(data.startswith(b"CONNECT claude.ai:443"))
            gate.stop_event.set()

        upstream.sendall.side_effect = sent
        with patch.object(gate, "run_guard") as subprocess_guard, \
             patch.object(gate, "validation_lock") as validation_lock, \
             patch.object(gate, "run_dedicated_fast_check", return_value=(True, "")) as fast_check, \
             patch.object(gate, "application_access", return_value=True), \
             patch.object(gate.socket, "create_connection", return_value=upstream) as connect:
            gate.relay(client, ("127.0.0.1", 9999))
        subprocess_guard.assert_not_called()
        validation_lock.__enter__.assert_not_called()
        fast_check.assert_called_once_with("reality", 6)
        connect.assert_called_once_with(("127.0.0.1", 19201), timeout=3.0)
        upstream.sendall.assert_called_once()

    def test_changed_generation_before_registration_never_forwards_bytes(self):
        self.select("reality")
        self.prove_dns("reality")
        client, upstream = Mock(), Mock()
        client.recv.return_value = b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n"

        def connect(*args, **kwargs):
            with gate.route_state_lock:
                gate.revoke_selected_route_locked("changed while opening local socket")
                self.select("tls")
            return upstream

        with patch.object(gate, "run_dedicated_fast_check", return_value=(True, "")), \
             patch.object(gate, "application_access", return_value=True), \
             patch.object(gate.socket, "create_connection", side_effect=connect):
            gate.relay(client, ("127.0.0.1", 9999))
        upstream.sendall.assert_not_called()
        upstream.close.assert_called_once()

    def test_unconfirmed_connection_is_rejected_before_route_check(self):
        self.select("hy2")
        client = Mock()
        client.recv.return_value = b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n"
        with patch.object(gate, "run_dedicated_fast_check") as fast_check, \
             patch.object(gate, "application_access", return_value=False), \
             patch.object(gate.socket, "create_connection") as connect:
            gate.relay(client, ("127.0.0.1", 9999))
        self.assertIn(b"403 Confirmation required", client.sendall.call_args.args[0])
        fast_check.assert_not_called()
        connect.assert_not_called()

    def test_permission_revoked_while_connecting_prevents_first_write(self):
        self.select("hy2")
        self.prove_dns("hy2")
        client, upstream = Mock(), Mock()
        client.recv.return_value = b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n"
        with patch.object(gate, "run_dedicated_fast_check", return_value=(True, "")), \
             patch.object(gate, "application_access", side_effect=[True, False]), \
             patch.object(gate.socket, "create_connection", return_value=upstream):
            gate.relay(client, ("127.0.0.1", 9999))
        upstream.sendall.assert_not_called()
        upstream.close.assert_called_once()

    def test_new_connection_checks_the_current_pinned_route_in_process(self):
        state = {
            "same_exit_failover": True, "family": "clash-mihomo",
            "deployment": ccg_guard.ISOLATED, "expected_ip": ccg_guard.FIXED_IP,
            "expected_region": ccg_guard.FIXED_REGION, "probe_state": "/unused/probe",
            "controller": {"kind": "unix", "path": "/unused/control.sock"},
        }
        self.load_state.return_value = state
        with patch.object(ccg_guard, "check_fast", return_value=None) as guard:
            self.assertEqual(gate.run_dedicated_fast_check("reality", 6), (True, ""))
            guard.assert_called_once_with(ccg_guard.state_for_route(state, "reality"))
            guard.side_effect = OSError
            self.assertEqual(gate.run_dedicated_fast_check("reality", 6), (False, "OSError"))
        state["controller"]["kind"] = "tcp"
        with patch.object(ccg_guard, "check_fast") as guard:
            self.assertFalse(gate.run_dedicated_fast_check("reality", 6)[0])
            guard.assert_not_called()


if __name__ == "__main__":
    unittest.main()
