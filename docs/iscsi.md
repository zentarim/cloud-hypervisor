# iSCSI disks

Added in this fork for non-local disk backends. See
[NOTICE](../NOTICE). Documentation is licensed under CC-BY-4.0.

Cloud Hypervisor can back a virtio-block disk with a logical unit (LU) of
a remote [iSCSI](https://www.rfc-editor.org/rfc/rfc7143) target, for
example `tgtd` or the Linux kernel target (LIO). The iSCSI initiator is
built into Cloud Hypervisor, so neither `open-iscsi`, the host iSCSI
kernel modules, `libiscsi` nor a vhost-user backend is needed.

## Usage

The LU is selected with the `iscsi` option of `--disk`, which takes an
iSCSI URI instead of `path`, and the `iscsi_initiator_name` option, which
is required with it:

```shell
# Default port 3260, LUN 0
--disk iscsi=iscsi://192.168.0.10/iqn.2026-01.com.example:data,iscsi_initiator_name=iqn.2026-01.com.example:vm1

# Explicit port and LUN, IPv6
--disk iscsi=iscsi://[fd00::10]:3261/iqn.2026-01.com.example:data/1,iscsi_initiator_name=iqn.2026-01.com.example:vm1
```

The URI has the form `iscsi://host[:port]/<target-name>[/<lun>]`, the
subset of the `libiscsi` syntax without credentials and options. The
target name may be percent-encoded, and the LUN defaults to 0. User
names, passwords and query parameters are rejected, since the URI shows
up in logs, snapshots and the API.

The initiator name identifies the VM to the target, which usually grants
access per initiator name. It must be a valid iSCSI name starting with
`iqn.`, `eui.` or `naa.`, of at most 223 bytes. No default is generated.

The LU is always exposed to the guest as raw data; `image_type` may be
omitted or set to `raw`. The `iscsi` option cannot be combined with
`path`, `nbd`, `vhost_user` or `direct=on`.

The same fields are available as `iscsi` and `iscsi_initiator_name` in the
`DiskConfig` of the HTTP API, so iSCSI disks can also be hot-plugged with
`ch-remote add-disk iscsi=...`.

## Example with tgt

```shell
qemu-img create -f raw /var/lib/images/data.img 10G
tgtd
tgtadm --lld iscsi --op new --mode target --tid 1 -T iqn.2026-01.com.example:data
tgtadm --lld iscsi --op new --mode logicalunit --tid 1 --lun 1 -b /var/lib/images/data.img
tgtadm --lld iscsi --op bind --mode target --tid 1 -I ALL

cloud-hypervisor \
    --kernel ./vmlinux \
    --disk path=focal-server-cloudimg-amd64.raw \
           iscsi=iscsi://127.0.0.1/iqn.2026-01.com.example:data/1,iscsi_initiator_name=iqn.2026-01.com.example:vm1 \
    ...
```

`tgtd` exposes a controller at LUN 0, which is not a disk, so the image is
LUN 1. Creating a disk from a LU that is not a direct access block device
fails.

## Sessions

Each virtio queue of a disk uses its own iSCSI session, with a single TCP
connection. With io_uring, requests from the guest are pipelined on each
session, within the command window granted by the target; otherwise they
are sent one at a time. The session opened while creating the disk is
reused by the first queue.

- The sessions of the other queues are logged in when the guest activates
  the device. The target must accept one session per queue from the same
  initiator name, otherwise the device fails to activate. Each session
  uses a random ISID, so sessions never replace each other.
- A flush is sent as SYNCHRONIZE CACHE for the whole LU, so it covers
  writes made on every session.
- When the guest resets the device, for example on reboot, the disk logs
  in again. The LU must keep the same capacity and block size, otherwise
  the device fails to activate. An idle session sends a Logout Request
  when it is closed, without waiting for the response.
- A LU that the target reports as write protected can only be used with
  `readonly=on`.
- A login redirected by the target (status class 1, `TargetAddress`) is
  followed once. Each new session starts at the portal of the URI.

The logical block size of the LU is the logical block size of the virtio
disk, and requests that are not aligned to it fail. `guest_block_size`
cannot be smaller than it. The physical block size and optimal transfer
length reported by the LU are passed to the guest. Larger guest requests
are split into several SCSI commands according to the negotiated
`MaxBurstLength` and the Block Limits VPD page.

A command that ends with a unit attention, for example after the LU was
resized or reset at the target, is sent again up to 5 times. Any other
error fails the request with an I/O error, and the sense data is logged.

## Discard and write zeroes

Discard and write zeroes are offered to the guest when the Logical Block
Provisioning VPD page of the LU reports WRITE SAME (16) with unmapping
(`LBPWS`). Discard is sent as WRITE SAME (16) with the UNMAP bit and a
block of zeroes, write zeroes as WRITE SAME (16) without it. A target only
unmaps blocks that then read back as zeroes (SBC-4, 4.7.3.4.4), so both
leave zeroes behind, which virtio requires for write zeroes with unmap.
Requests are split according to the maximum WRITE SAME length of the
Block Limits VPD page. The UNMAP command is not used.

## Timeouts and keep-alive

The timeout and TCP keep-alive options of [NBD disks](nbd.md#timeouts-and-keep-alive)
apply to iSCSI disks with the same defaults and meaning:
`handshake_timeout`, `socket_timeout`, `tcp_keepalive`,
`tcp_keepalive_idle`, `tcp_keepalive_interval` and `tcp_keepalive_count`.
`handshake_timeout` bounds each TCP connect attempt and every read and
write of the login, including a redirected login.

```shell
--disk iscsi=iscsi://192.168.0.10/iqn.2026-01.com.example:data/1,iscsi_initiator_name=iqn.2026-01.com.example:vm1,socket_timeout=60,tcp_keepalive=on
```

- A session that times out, loses its connection, receives a malformed
  PDU or is asked by the target to log out is treated as lost: every
  request in flight on it fails at once with an I/O error, and later
  requests fail immediately. Timed out commands are never sent again.
- With io_uring, the disk receives from the target while it is idle, so
  it answers NOP-In pings and notices a closed connection at any time.
  An idle session never times out, and a stalled target is detected
  within twice `socket_timeout` after a request is sent.
- Without io_uring, the disk only receives from the target while requests
  are in flight. Targets that drop sessions whose initiator does not
  answer NOP-In pings while idle, such as LIO with its default
  `nopin_timeout`, then drop idle sessions, and the next requests fail.
- The initiator never sends NOP-Out pings of its own.

## Snapshot, restore and live migration

The disk contents live on the target and are not part of a snapshot or of
the migration stream. As for raw files, writes are made durable only by
flush requests from the guest; pausing the VM does not flush the sessions.
The destination of a migration or restore logs in to the same URI with
the same initiator name, so the target must be reachable from there and,
for live migration, accept the sessions of the destination while the
source is still logged in: two sessions per queue.

## Limitations

- Only `AuthMethod=None` is supported; CHAP is not.
- Header and data digests are not supported.
- iSER and TLS are not supported.
- There is no discovery (SendTargets); the target name must be given.
- There is no reconnect: if a session is lost, pending and later
  requests on that queue fail with an I/O error. Error recovery levels
  above 0, task management functions and multiple connections per
  session are not used.
- Persistent reservations and resizing are not supported.
- Advisory host-side locking (see [disk locking](disk_locking.md)) does
  not apply, since there is no local file. The target is responsible for
  controlling concurrent access.
- With [Landlock](landlock.md) enabled, portals should be given as IP
  addresses since host name resolution needs files outside the sandbox.
