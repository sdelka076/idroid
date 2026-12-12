# The GPU path's built files

Three files the APK carries, and their builds depend on nothing in this tree:

| file                  | built from                                              |
|-----------------------|---------------------------------------------------------|
| `gpu-host`            | `gpu/host/gpu-host.cpp` and the library's C header      |
| `libreims_vgpu.so`    | reims-vgpu at `abc5591` + `gpu/patches/reims-vgpu.patch` |
| `reims-vgpu-compile`  | the same crate, its compile helper                      |

`record-device` is not here: the APK does not carry it (it is a debugging tool that runs on
a phone with a Mac's record beside it).

They are checked in because rebuilding them took eight to twelve minutes of every build for
bytes that did not change: `gpu/host/gpu-host.cpp` includes no kernel header, and the library
comes from a pinned upstream commit. `hashes.txt` records the input they were built from --
the sources, `gpu/env.sh`, `scripts/build-gpu.sh` and the `gpu/patches` tree -- and the
`gpu-prebuilt` job in `.github/workflows/apk-android.yml` compares it with the tree: when it
matches, `gpu-host` is skipped and the APK takes these files.

To rebuild: run `APK (Android-only)` by hand with `rebuild` checked, download the
`gpu-host-linux` artifact, put `gpu-host`, `libreims_vgpu.so` and `reims-vgpu-compile` here,
and write the new `hashes.txt` line the job printed. Commit all four.

The files are unstripped builds; `scripts/build-apk.sh` strips them on the way into the APK.
