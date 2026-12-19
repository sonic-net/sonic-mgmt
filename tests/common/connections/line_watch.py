"""
Watches what a console line shows while a connection is being made.

The connection feeds LineWatch every chunk it reads, before any other code sees it, so the watch
sees all of the line whoever is reading: netmiko's own reads, or the login's. When the line shows
something the connect does not handle itself, the watch raises, and the exception ends the
connect wherever it was. It also notes when the console server says the line is ours, which an
attach waits for.
"""
import re

from netmiko.exceptions import ConnectionException

# What console servers say when they refuse a session because someone else holds the line.
PORT_IN_USE_NOTICES = [
    r"Port is in use\. Closing connection",     # Digi
    r"Cannot connect: line \[\d+\] is busy",    # SONiC console server
    r"Sorry, port is busy!",                    # Raritan
]
PORT_IN_USE_RE = re.compile("|".join(PORT_IN_USE_NOTICES))
# What console servers say when they give us the line.
LINE_CONNECTED_NOTICES = [
    r"Successful connection to line \[\d+\]",   # SONiC console server
    r"You are now master for the port",         # Raritan
]
LINE_CONNECTED_RE = re.compile("|".join(LINE_CONNECTED_NOTICES))
# How much of the end of the text already read is joined to the next chunk, so that a notice
# split between two reads is still found. Longer than any notice.
KEEP_CHARS = 256


class PortInUseException(ConnectionException):
    '''The console server refused the session: someone else holds the line.'''


class LineWatch(object):
    """Fed each chunk read while connecting. Raises when the line shows what the connect does not handle."""

    def __init__(self):
        self._previous_end = ""     # the last KEEP_CHARS characters read before this chunk
        self.error = None           # the exception the watch raised, if any
        self.line_connected = False     # whether the console server has said the line is ours

    def feed(self, text):
        if self.error is not None:
            return                  # already raised; the connect is ending, so stay quiet
        text = self._previous_end + text
        self._previous_end = text[-KEEP_CHARS:]
        match = PORT_IN_USE_RE.search(text)
        if match:
            self.error = PortInUseException("Console server refused the session: " + match.group(0))
            raise self.error
        if LINE_CONNECTED_RE.search(text):
            self.line_connected = True
