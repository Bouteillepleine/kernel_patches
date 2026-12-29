#!/usr/bin/env python3
"""Close the VPNHide control node's two open doors, in the tree.

usage: harden_vpnhide_node.py <common-kernel-root>

WHAT IS WRONG UPSTREAM.

kpatch/security/vpnhide/core.c registers /dev/vpnhide_ctrl (MODNAME) through
misc_register() with `.mode = 0666`, and its file_operations wires .read and .write with no
permission check of any kind. Only .unlocked_ioctl calls capable(CAP_NET_ADMIN).

vpnhide_dev_read() renders the live policy snapshot: the LSPosed target UID
list, the per-app hook masks, the hidden interface-name prefixes and the active
VPN interface names. There is one uid check in it, and it only covers the path
where nothing has changed --

    if (reader->generation >= gen) {
            if (from_kuid(&init_user_ns, current_uid()) != 1000)
                    return 0;

-- so a reader whose generation is behind (every first open, and every open
after a config change) falls through and gets the snapshot regardless of uid.

A world-readable node that names the interfaces being hidden, and the apps
being lied to, is a working detection oracle against the feature's own purpose:
a target app opens it and learns both that VPNHide is present and that it is on
the list. That is strictly worse than not hiding, because an app that can see
the cloak can treat the cloak itself as the signal.

WHY THIS IS A SCRIPT AND NOT A .patch.

core.c is 2357 lines of someone else's actively developed file, and we track
its main branch. A context patch against it rots at the next refactor, and
`patch` would then either reject (build fails, fine) or apply at an offset into
a function that has since been reshaped (build passes, hardening silently
elsewhere). So this edits by structure and asserts its anchors, the same way
upstream's own inject_modern.py does: exactly one match or the run fails.

It is idempotent -- both edits detect their own output and return -- so the
apply stage can run it twice without doubling the gate.

WHAT IT CHANGES.

  1. .mode 0666 -> 0600 in the vpnhide_misc miscdevice initializer. The daemon
     runs as root -- daemon/main.c and kmod/vpnhide_ctl.c are the only two
     openers in the project, both privileged -- so nothing else has any
     business opening the node.

  2. A capability gate at the top of vpnhide_dev_open(), which is the single
     choke point for read, write AND ioctl. Gating open rather than read and
     write separately means one assertion instead of two, and it cannot be
     bypassed by a path that upstream adds to fops later.

The gate admits CAP_NET_ADMIN or uid 1000, which is exactly the union of what
the two existing checks in the file already assume: unlocked_ioctl demands
CAP_NET_ADMIN, and vpnhide_dev_read's own uid test names 1000. It is
deliberately not narrower than upstream's own expectations -- the aim is to stop
an arbitrary app reading the policy, not to re-architect who may drive the
driver.
"""
import io
import re
import sys

REL = 'security/vpnhide/core.c'

GATE = (
    '\tif (!capable(CAP_NET_ADMIN) &&\n'
    '\t    from_kuid(&init_user_ns, current_uid()) != 1000)\n'
    '\t\treturn -EPERM;\n'
    '\n'
)
GATE_MARKER = 'if (!capable(CAP_NET_ADMIN) &&'
OPEN_ANCHOR = '\treader = kzalloc(sizeof(*reader), GFP_KERNEL);\n'

MISC_RE = re.compile(
    r'(struct\s+miscdevice\s+vpnhide_misc\s*=\s*\{)(.*?)(\n\};)', re.S)
MODE_RE = re.compile(r'(\.mode\s*=\s*)0(?:666|644|660)\b')


def fail(message):
    print('::error::apply_vpnhide: ' + message)
    sys.exit(1)


def main():
    if len(sys.argv) != 2:
        print('usage: harden_vpnhide_node.py <common-kernel-root>',
              file=sys.stderr)
        return 2
    path = sys.argv[1].rstrip('/') + '/' + REL
    try:
        text = io.open(path, encoding='utf-8').read()
    except IOError:
        fail('%s is not in the tree -- apply.sh did not copy the driver, so '
             'there is nothing to harden and nothing to build' % REL)

    changed = []

    # --- 1. the node's mode -------------------------------------------------
    blocks = MISC_RE.findall(text)
    if len(blocks) != 1:
        fail('%s: expected one `struct miscdevice vpnhide_misc = {` '
             'initializer, found %d -- upstream moved the device '
             'registration and this script must be re-read against it'
             % (REL, len(blocks)))
    head, body, tail = blocks[0]
    if '.mode' not in body:
        fail('%s: vpnhide_misc has no .mode member. misc_register() then '
             'leaves the node at its default, which is NOT necessarily 0600 '
             '-- confirm what the tree gives it before dropping this check'
             % REL)
    if MODE_RE.search(body):
        new_body = MODE_RE.sub(r'\g<1>0600', body, count=1)
        if MODE_RE.search(new_body):
            fail('%s: vpnhide_misc declares .mode more than once' % REL)
        text = text.replace(head + body + tail, head + new_body + tail, 1)
        changed.append('node mode -> 0600')
    elif '0600' in body:
        pass
    else:
        fail('%s: vpnhide_misc .mode is neither 0600 nor one of the '
             'world/group-readable modes this script knows how to tighten. '
             'Read it and decide deliberately.' % REL)

    # --- 2. the open() gate -------------------------------------------------
    if GATE_MARKER in text:
        pass
    else:
        count = text.count(OPEN_ANCHOR)
        if count != 1:
            fail('%s: expected one %r to anchor the open() gate, found %d -- '
                 'vpnhide_dev_open() was reshaped upstream'
                 % (REL, OPEN_ANCHOR.strip(), count))
        index = text.index(OPEN_ANCHOR)
        # The anchor is the first statement after the declaration block, so
        # inserting before it keeps declarations first and the gate ahead of
        # every allocation.
        text = text[:index] + GATE + text[index:]
        changed.append('open() gated on CAP_NET_ADMIN or uid 1000')

    if changed:
        io.open(path, 'w', encoding='utf-8', newline='').write(text)
        for line in changed:
            print('   hardened: ' + line)
    else:
        print('   hardened: already applied (mode 0600, open() gated)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
