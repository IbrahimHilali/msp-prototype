import unittest
from physical_protocols.command_lifecycle import CommandState, SimulatedCommand


class CommandLifecycleTests(unittest.TestCase):
    def test_success_path(self):
        c = SimulatedCommand("cmd-1", 2000)
        for state in (CommandState.ACCEPTED, CommandState.RUNNING, CommandState.SUCCEEDED):
            self.assertEqual(c.transition(state, now_ms=1000), state)

    def test_terminal_state_is_immutable(self):
        c = SimulatedCommand("cmd-2", 2000)
        c.transition(CommandState.CANCELLED, now_ms=1000)
        with self.assertRaises(ValueError):
            c.transition(CommandState.RUNNING, now_ms=1000)

    def test_deadline_prevents_acceptance(self):
        c = SimulatedCommand("cmd-3", 1000)
        with self.assertRaises(ValueError):
            c.transition(CommandState.ACCEPTED, now_ms=1000)
        c.transition(CommandState.EXPIRED, now_ms=1000)

    def test_invalid_transition_rejected(self):
        c = SimulatedCommand("cmd-4", 2000)
        with self.assertRaises(ValueError):
            c.transition(CommandState.SUCCEEDED, now_ms=1000)

    def test_running_can_cancel(self):
        c = SimulatedCommand("cmd-5", 2000)
        c.transition(CommandState.ACCEPTED, now_ms=1000)
        c.transition(CommandState.RUNNING, now_ms=1000)
        self.assertEqual(c.transition(CommandState.CANCELLED, now_ms=1001), CommandState.CANCELLED)


if __name__ == "__main__":
    unittest.main()
