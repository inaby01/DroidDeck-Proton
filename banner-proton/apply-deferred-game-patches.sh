#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/wine"
apply() {
  local p=$1
  echo "deferred game patch: $(basename "$p")"
  patch -Np1 --forward < "$p"
}
apply "$root/patches/game-patches/wow-forever-arm64ec-ntdll.patch"
apply "$root/patches/wine-hotfixes/pending/server-android-shared-storage-owner.patch"
apply "$root/patches/wine-hotfixes/pending/server-directory-users-ace.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-i386-recover-lost-wake-on-address.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-wine-files-not-readonly.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-android-storage-case-insensitive.patch"
apply "$root/patches/game-patches/dirt-telemetry-sendto-closed-socket.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-wow64-exe-preferred-base.patch"
apply "$root/patches/wine-hotfixes/pending/winebuild-arm64x-import-thunk-hotpatch.patch"
apply "$root/patches/wine-hotfixes/pending/winex11-report-ime-context-focus.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-arm64ec-process-breakpoint-rip.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-server-return-event-sync-fd-on-create.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-close-sync-handle-outside-fd-cache-mutex.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-server-reuse-closed-private-events.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-skip-xattr-queries-on-unsupported-filesystems.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-skip-listing-case-folding-dir-for-missing-file.patch"
apply "$root/patches/wine-hotfixes/pending/winedmo-flush-parser-on-drain.patch"
apply "$root/patches/wine-hotfixes/pending/winedmo-accept-input-after-drain.patch"
apply "$root/patches/wine-hotfixes/pending/mmdevapi-skip-death-stranding-code-hooks-on-arm64ec.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-arm64ec-get-context-null.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-futex-entry-pool.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-arm64ec-fill-hybrid-pointers-in-image-copies.patch"
apply "$root/patches/wine-hotfixes/pending/winebus-preserve-signal-handlers-when-initializing-sdl.patch"
apply "$root/patches/wine-hotfixes/pending/services-windows-pipe-timeout.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-fixed-allocations-above-host-address-limit.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-keep-libc-in-native-syscall-dispatch-range.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-treat-syscalls-from-host-code-as-native.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-retry-blocking-signals-dropped-by-a-tracer.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-map-pe-header-from-file-under-emulation.patch"
apply "$root/patches/wine-hotfixes/pending/ntdll-share-large-image-pages.patch"
if [ -f "$root/FEX/CMakeLists.txt" ]; then
  bash "$root/patches/fex/apply.sh" "$root/FEX" "$(cat "$root/patches/fex/release")"
fi

# Keep this after prep.sh's clean-Wine check. Use -C because FEX patching changes cwd.
. "$root/banner-proton/PINS"
softdenchi_patch="$root/patches/softdenchi-fixes.patch"
echo "SoftDenchi patch source commit: $SOFTDENCHI_PATCH_COMMIT"
echo "$SOFTDENCHI_PATCH_SHA256  $softdenchi_patch" | sha256sum -c -
git -C "$root/wine" apply --check "$softdenchi_patch"
git -C "$root/wine" apply "$softdenchi_patch"
git -C "$root/wine" apply --reverse --check "$softdenchi_patch"

# The wineserver keeps the user SID a prefix carries (patches/softdenchi-user-sid.patch, our own).
sid_patch="$root/patches/softdenchi-user-sid.patch"
echo "SoftDenchi user SID patch"
git -C "$root/wine" apply --check "$sid_patch"
git -C "$root/wine" apply "$sid_patch"
git -C "$root/wine" apply --reverse --check "$sid_patch"

# Lines that tell where a new process's wineserver socket went missing (patches/softdenchi-fd-diag.patch, our own).
fd_diag_patch="$root/patches/softdenchi-fd-diag.patch"
echo "SoftDenchi fd diagnostics patch"
git -C "$root/wine" apply --check "$fd_diag_patch"
git -C "$root/wine" apply "$fd_diag_patch"
git -C "$root/wine" apply --reverse --check "$fd_diag_patch"
