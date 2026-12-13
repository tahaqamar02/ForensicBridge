# Engine capability inventory

Source: [ANSSI DFIR-OGRE](https://github.com/ANSSI-FR/dfir-ogre), checkout c48507b238e9a3e6b89af8863e46e0fc1a9b2faf; Windows plugin checkout 1f9af43efc8d25a1195626adc83445c9b4d878bb. Both are beta software. Configuration and parser implementation must be present together; an XML mapping alone does not prove a given input can be parsed.

| Operation | Upstream interface | Current verification |
| --- | --- | --- |
| Individual artifacts | `dfir-ogre plugin`, explicit filename and XML plugin configuration | Six specific parser/fixture combinations validated through the native CLI and restricted worker; compatibility with other inputs is not established |
| Collection of ordinary files from one host | `dfir-ogre folder`, matching configured patterns | EVTX and Prefetch registered-item collections are integrated and fixture-tested; other folder mappings remain unverified |
| DFIR-ORC collection | `dfir-ogre orc`, Outcome.json and associated archives | One registered, unencrypted 7z archive with a fixed EVTX mapping is integrated and fixture-tested; other ORC inputs remain unverified |
| Windows event logs, prefetch, browser, registry-related and NTFS records | Plugin-dependent; inspect installed mappings and compatible input for each | One upstream fixture each validated for EVTX, Prefetch, Firefox history, WordWheelQuery, and NTFSInfo CSV; other inputs are unverified |
| Timelines and structured formats | Upstream supports timeline and JSONL/CSV variants | JSONL outputs validated for the six fixtures; ForensicBridge derives a bounded timeline from selected supported timestamp fields |
| Raw disk images, memory images, packet captures | Not handled by DFIR-OGRE | Added as built-in parsers; see "Built-in evidence parsers" below |

ForensicBridge must add case management, custody, access control, audit, search, correlation and reporting around genuine engine results. Hash matching is an integrity check, not proof of complete forensic soundness. Archive parsing and untrusted parser execution require isolation and resource controls before use.

The checked-out Windows plugin configuration contained 72 XML files, all of which were well-formed when inventoried. Named mappings include `evtx.xml`, `prefetch.xml`, Chrome and Firefox history, registry subdirectories, and NTFS-related mappings. The presence of those files does not establish that an arbitrary artifact is compatible or that a parser successfully processed it. Run `python scripts/inventory-engine.py` after setup to enumerate mappings.

## Direct SRUM plugin validation

On 2026-11-25, the pinned Windows plugin source (commit `1f9af43efc8d25a1195626adc83445c9b4d878bb`) was invoked directly with its upstream `SRUDB.dat` fixture and the pinned DFIR-OGRE common runtime (commit `0720c6a5473dfffd646e13f8cf05cae223e95a1e`). It reported 2,355 output records across 14 JSONL files, including 1,660 application-timeline rows. Record 94's timestamp and application ID matched the upstream test, and the source fixture's SHA-256 remained `fb3b913c8a94fae7d73f6d5641af9dd1a0040133744e07927082214a436d5c00` before and after. `scripts/verify-srum-plugin.py` reproduces this direct invocation when its dependencies and upstream fixture are available.

This narrowly validates that specific SRUM plugin and fixture. It loads the upstream plugin module directly without importing unrelated plugins and **does not** validate the full OGRE CLI, sandbox, arbitrary ESE databases, or other artifact categories. This earlier direct-plugin check is supplemented by the later installed CLI fixture validation below.

## Installed CLI fixture validation

The pinned DFIR-OGRE CLI installation was tested directly against six hash-identified upstream fixtures using `scripts/verify-native-fixtures.py`. Observed outputs: SRUM 2,355 rows, EVTX 123 rows, Prefetch 5 rows, Firefox history 21 rows, registry WordWheelQuery 2 rows, and NTFSInfo collection CSV 3 rows. Selected fields were checked against upstream fixture tests and each input's SHA-256 was unchanged. NTFSInfo here means a DFIR-ORC-style collected CSV, not a raw disk image. These tests do not establish compatibility with arbitrary versions, artifacts or collections, nor do they validate a container integration for all six.

## Bounded ZIP member import

ForensicBridge can inspect a registered ZIP and import an individual eligible regular member as derived evidence, recording the parent archive, member index and path. The resulting file can be sent to one of the six separately verified parser paths; an upstream EVTX member was tested through the native worker. This is supplementary evidence management, not evidence that the native OGRE folder/ORC collection commands are integrated. See [OGRE.md](OGRE.md) for limits and security boundaries.

## Native folder-mode fixture validation

The pinned DFIR-OGRE container was tested with a controlled folder containing the hash-identified upstream EVTX and Prefetch fixtures. It returned 246 EVTX records from two copies with the same basename in different directories and five Prefetch records. Every record retained the expected relative source path and host, a matching symlink was skipped, and the originals and copies retained their initial SHA-256 hashes. The command used a read-only input mount and a network-disabled, resource-limited container. Reproduce it with `python3 scripts/verify-folder-fixtures.py --image sha256:IMAGE_ID --windows PATH_TO_PINNED_WINDOWS_CHECKOUT` (replace the image argument with a complete trusted image ID). This validates these fixture combinations only, not arbitrary collections or hostile inputs. The application also supports selected registered EVTX and Prefetch items through native folder mode; see [OGRE.md](OGRE.md) for provenance, limits, and failure handling.

## Native ORC fixture validation

Using the pinned upstream OGRE checkout at `c48507b238e9a3e6b89af8863e46e0fc1a9b2faf`, the unencrypted `test/data/archive/SampleOrc.7z` fixture (SHA-256 `c92b5c0dd511c74df330c9f9a46afbb754f0cc3de3c4e6cf3c13e013081147b0`) produced 22 Windows events from three paths in the nested `Event.7z`. The application, independent MCP server and Chromium workflow were tested with this fixture. The archive hash was unchanged. Two upstream archive traversal tests also passed inside the restricted container. These results cover this fixture and mapping only and do not prove safe handling of arbitrary or hostile archives.

## Built-in evidence parsers (non-OGRE)

ForensicBridge also ships built-in parsers for common evidence formats that
DFIR-OGRE does not handle. Each runs in a **resource-limited subprocess** (memory,
CPU, output-size, descriptor and wall-clock limits, minimal environment, input by
passed descriptor) — process isolation, not an OS security sandbox — and reuses
the same case-scoped indexing, provenance, hash commitments, timeline, correlation
and audit pipeline as the OGRE workers. The stored evidence SHA-256 is verified
before and after processing. They are available without a worker image and are
exposed through the API (`POST /api/cases/{id}/processing/local`), the independent
MCP server (`process_local`) and the Artifact Explorer.

| Parser | Input | Output data types | Timeline fields |
| --- | --- | --- | --- |
| `pcap` | Network capture (classic pcap / pcapng, Ethernet, raw IP, Linux SLL) | `network_packets` (timestamp, src/dst IP, ports, protocol, TCP flags, length) | packet capture time |
| `disk_image` | Raw disk image (`.dd`/`.raw`) | `disk_image_overview`, `disk_partitions` (MBR and GPT entries, type, size, filesystem hint) | none (no reliable per-partition timestamp) |
| `lnk` | Windows Shell Link (`.lnk`) | `lnk_shortcut` (target MAC times, size, attributes, name/relative path/working dir/arguments) | target creation/modification/access time |
| `memory` | Memory image | `memory_overview` (format detection: Windows crash dump, LiME, hibernation, ELF core, raw; size; crash-dump header fields) | none |

Validation and limits:

- Each parser validates the file's structure and rejects unrecognized, truncated,
  oversized or wrong-format inputs (for example, a registry hive submitted as a
  memory image, or an E01/qcow2/vmdk container submitted as a raw disk image).
- Network capture parsing extracts **packet and transport metadata only**; packet
  payloads are never written out. IP endpoints are indexed as `ip_address`
  correlation entities; LNK target paths are indexed as path/file-name entities.
- Disk-image support reads the **partition layout** (MBR and GPT) and probes each
  partition's first sectors for a filesystem signature (NTFS, exFAT, FAT, ext2/3/4,
  XFS). It does not mount filesystems or extract file contents; container formats
  (E01/qcow2/vmdk) must be converted to raw first.
- Memory support performs **format triage** (identification, size, crash-dump
  header fields). Deep plugin analysis (process and network listing) requires
  Volatility 3 and symbol tables matching the captured OS build; availability is
  reported in `GET /api/processing/capabilities`.
- Parsing runs with the application's own OS identity and no OS, filesystem or
  network sandbox; use only trusted or synthetic test material.

These parsers are covered by `tests/test_local_parsers.py` with synthetic
fixtures for each format (classic pcap and pcapng, MBR and GPT disk images, a
Windows LNK, and crash-dump and raw memory images), including timeline and
correlation integration, output verification, validation, error handling, and
case-isolation checks. They run in the standard suite with no external fixtures.
