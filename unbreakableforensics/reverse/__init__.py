"""Readers and triage for the reverse-engineering stages of version 4 (V4.6 onwards).

Everything here reads code objects found in a process export. Those bytes were put there by whatever ran on the
phone and may be built to break a parser, so every reader follows the hostile-input rules of
every offset, size and count is checked against the bytes
present before use, counts are capped, nothing recurses, a failed check ends that object with a named reason, and
nothing read is ever used as a path, an argument or code. Standard library only.
"""
