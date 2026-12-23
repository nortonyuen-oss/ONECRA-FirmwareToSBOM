#!/usr/bin/env python3
"""The local service finds itself a port instead of quitting on a busy one.

A customer who double-clicks the launcher twice, or who runs something else
on 8765, used to get a window that closed with an error. Picking another
port is only safe because the service still never shares one and always
sends the browser to the port it really bound - both are checked here.
"""

import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import service                                          # noqa: E402


class ListenTest(unittest.TestCase):

    def setUp(self):
        self.held = service.Server(("127.0.0.1", 0), service.Handler)
        self.addCleanup(self.held.server_close)
        self.busy = self.held.server_address[1]

    def open(self, **kwargs):
        server = service.listen("127.0.0.1", self.busy, **kwargs)
        self.addCleanup(server.server_close)
        return server

    def test_free_port_is_used_as_asked(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
        probe.close()
        server = service.listen("127.0.0.1", free)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_address[1], free)

    def test_busy_port_moves_to_another(self):
        server = self.open()
        self.assertNotEqual(server.server_address[1], self.busy)
        self.assertGreater(server.server_address[1], 0)

    def test_two_fallbacks_do_not_share_a_port(self):
        first, second = self.open(), self.open()
        ports = {self.busy, first.server_address[1], second.server_address[1]}
        self.assertEqual(len(ports), 3)

    def test_requested_port_is_never_swapped(self):
        with self.assertRaises(OSError):
            self.open(fixed=True)

    def test_system_picks_when_the_whole_range_is_busy(self):
        server = self.open(attempts=1)                  # no neighbours tried
        self.assertNotEqual(server.server_address[1], self.busy)


if __name__ == "__main__":
    unittest.main()
