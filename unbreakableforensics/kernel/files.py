"""Turn kernel file-system objects into path names.

Follows ``struct dentry``, ``struct mount`` (``fs/mount.h``) and
``struct vfsmount`` at Linux v6.1. A path is built the way ``d_path`` does
it: walk ``d_parent`` up to the root of the mount, then continue from the
mount point in the parent mount, until the global root is reached.

Differences from ``/proc/PID/maps``: pseudo files (memfd, DMA-BUF, ashmem)
are shown as ``/`` plus the dentry name, without the `` (deleted)`` suffix
the kernel adds, and deleted ordinary files are not marked.
"""

from __future__ import annotations

import struct

MAX_DEPTH = 128


class PathResolver:
    def __init__(self, ctx):
        p = ctx.p
        self.ctx = ctx
        self.d_parent = p.offset("dentry", "d_parent")
        self.d_name = p.offset("dentry", "d_name")
        self.qstr_name = p.offset("qstr", "name")
        self.mount_mnt = p.offset("mount", "mnt")
        self.mount_parent = p.offset("mount", "mnt_parent")
        self.mount_point = p.offset("mount", "mnt_mountpoint")
        self.mnt_root = p.offset("vfsmount", "mnt_root")
        self.mnt_sb = p.offset("vfsmount", "mnt_sb")
        self.f_path = p.offset("file", "f_path")
        self.path_mnt = p.offset("path", "mnt")
        self.path_dentry = p.offset("path", "dentry")
        self.i_sb = p.offset("inode", "i_sb")
        self.i_ino = p.offset("inode", "i_ino")
        self.i_size = p.offset("inode", "i_size")
        self.i_dentry = p.offset("inode", "i_dentry")
        self.d_alias = p.offset("dentry", "d_u.d_alias")
        self.s_id = p.offset("super_block", "s_id")
        self._names: dict[int, str] = {}
        self._sb_mounts: dict[int, str] | None = None

    def name(self, dentry: int) -> str:
        if dentry not in self._names:
            pointer = self.ctx.u64(dentry + self.d_name + self.qstr_name)
            self._names[dentry] = (self.ctx.cstring(pointer, 256) if pointer else None) or "?"
        return self._names[dentry]

    def dentry_path(self, dentry: int, vfsmount: int | None) -> str:
        """Full path when ``vfsmount`` is known, else the path inside the file system."""
        ctx = self.ctx
        parts: list[str] = []
        mount = vfsmount - self.mount_mnt if vfsmount else None
        for _ in range(MAX_DEPTH):
            parent = ctx.u64(dentry + self.d_parent)
            root = ctx.u64(vfsmount + self.mnt_root) if vfsmount else None
            if parent is None:
                parts.append("?")
                break
            if parent == dentry and dentry != root:
                # A file-system root that is not the mount's root: either the
                # mount is unknown, or this is a pseudo file (memfd, DMA-BUF,
                # ashmem) whose dentry has no parent. Keep its own name.
                label = self.name(dentry)
                if label not in ("/", "?"):
                    parts.append(label)
                break
            if dentry == root:
                if mount is None:
                    break
                parent_mount = ctx.u64(mount + self.mount_parent)
                if not parent_mount or parent_mount == mount:
                    break
                dentry = ctx.u64(mount + self.mount_point)
                mount = parent_mount
                vfsmount = mount + self.mount_mnt
                if dentry is None:
                    break
                continue
            parts.append(self.name(dentry))
            dentry = parent
        return "/" + "/".join(reversed(parts))

    def file_path(self, file: int) -> str | None:
        ctx = self.ctx
        mnt = ctx.u64(file + self.f_path + self.path_mnt)
        dentry = ctx.u64(file + self.f_path + self.path_dentry)
        if not dentry:
            return None
        return self.dentry_path(dentry, mnt)

    def fs_name(self, inode: int) -> str | None:
        """The s_id of the inode's super block: the device of a disk file system, or a pseudo file system's own
        name (pipefs for an anonymous pipe, fs/super.c sget_fc copies the type name); None when not readable."""
        sb = self.ctx.u64(inode + self.i_sb)
        raw = self.ctx.read_kva(sb + self.s_id, 32) if sb else None
        return raw.split(b"\0")[0].decode("ascii", "replace") if raw else None

    def inode_summary(self, inode: int) -> dict:
        """Device name, inode number, size and a path (via the first dentry alias)."""
        ctx = self.ctx
        sb = ctx.u64(inode + self.i_sb)
        device = self.fs_name(inode)
        number = ctx.u64(inode + self.i_ino)
        size_raw = ctx.read_kva(inode + self.i_size, 8)
        size = struct.unpack("<q", size_raw)[0] if size_raw else None
        first = ctx.u64(inode + self.i_dentry)
        path = None
        if device == "bdev":
            return {"device": device, "inode": number, "size": size, "path": "[block device cache]"}
        if first:
            dentry = first - self.d_alias
            path = self.dentry_path(dentry, None)
            prefix = self.sb_mounts().get(sb)
            if prefix and prefix != "/":
                path = prefix.rstrip("/") + path
        return {"device": device, "inode": number, "size": size, "path": path}

    def sb_mounts(self) -> dict[int, str]:
        """Super block -> first mount point, from the initial mount namespace."""
        if self._sb_mounts is not None:
            return self._sb_mounts
        result: dict[int, str] = {}
        ctx, p = self.ctx, self.ctx.p
        try:
            nsproxy = ctx.u64(p.symbol("init_task") + p.offset("task_struct", "nsproxy"))
            mnt_ns = ctx.u64(nsproxy + p.offset("nsproxy", "mnt_ns")) if nsproxy else None
            head = mnt_ns + p.offset("mnt_namespace", "list") if mnt_ns else None
            link = p.offset("mount", "mnt_list")
        except Exception:
            head = None
        node = ctx.u64(head) if head else None
        seen = set()
        while node and node != head and node not in seen and len(seen) < 10000:
            seen.add(node)
            mount = node - link
            vfsmount = mount + self.mount_mnt
            sb = ctx.u64(vfsmount + self.mnt_sb)
            root = ctx.u64(vfsmount + self.mnt_root)
            if sb and sb not in result and root:
                result[sb] = self.dentry_path(root, vfsmount)
            node = ctx.u64(node)
        self._sb_mounts = result
        return result
