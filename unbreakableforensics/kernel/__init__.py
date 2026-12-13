"""Kernel-structure analysis: build a profile from the capture, then explain every page.

The modules here read Linux kernel data structures out of a memory image:

``memory``
    fast read-only access to physical memory and x86_64 page-table walks;
``arch``
    the processor-specific parts (page-table root, translation, user-space
    boundary); x86_64 is implemented, arm64 is recognised but refused;
``btf``
    the kernel's BPF Type Format (BTF) type information;
``kallsyms``
    the kernel's compressed symbol table, recovered from the image itself;
``isf``
    a Volatility 3 symbol file (ISF) built from BTF and kallsyms;
``profile``
    finds and cross-checks all of the above in one capture;
``pages``
    classifies every physical page from the kernel's ``struct page`` records
    and compares the totals with the kernel's own counters;
``modules``
    lists loaded kernel modules and their symbols, so addresses inside them
    can be named;
``vmalloc``
    lists the kernel's virtual memory areas and groups them by the function
    that asked for them (thread stacks, zram tables, BPF maps and so on);
``files``
    turns kernel file objects into paths, as ``d_path`` does;
``tasks``
    lists processes, their memory regions and open files, and links pages to
    the processes that map them. Region trees changed while the capture was
    being taken are checked node by node: moved nodes are followed, freed
    nodes are replaced from the node cache when exactly one replacement fits,
    and the regions are cross-checked against the region object cache;
``rammap``
    puts it all together for the ``ram-map`` command, and says for each
    search hit which page, process, region and file holds it;
``elf64``, ``lz4legacy``, ``bootimg`` and ``cleanref``
    read a clean kernel given by the examiner (vmlinux, Image or boot
    image, with System.map) and check that it is the capture's build, for
    the clean-kernel comparison.

Only the layouts checked against the Linux v6.1 and v5.15 sources are
supported so far, with x86_64 four-level paging (the Android 14 emulator
kernel) or arm64 with 4 KiB pages. Anything else is reported as unsupported
rather than guessed.
"""
