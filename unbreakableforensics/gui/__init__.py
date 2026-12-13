"""Desktop window for Unbreakable Forensics.

The window runs the existing command-line tool as a child process for every
capture and analysis step, so the command line stays the single engine. The
modules here are split so that everything except ``app`` and ``art`` can be
tested without a display:

- ``core``: checks, run folders and the list of steps to run (no Tkinter);
- ``jobs``: runs the steps one at a time off the window's thread;
- ``child``: the wrapper the steps run in, so Cancel can stop a step cleanly;
- ``devices``: the device list and the requirement check (slice 2);
- ``results``: short summaries of the files each step wrote;
- ``settings``: the few safe preferences the window remembers;
- ``app``: the Tkinter window itself.
"""
