#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Johannes Brügmann
#
# earlboot -- the measurement catalog (see policy.sh for the contract).
# Each provider prints ONE line, the measured value, or nothing when the
# source is absent. The <label> is the expectation's label (the kenv name,
# the path, the device) -- one provider serves many claims. Every provider
# states what it assumes.

# measure_kenv <variable> -- the loader's publication. Assumes mac_bootlock
# keeps loader.trust.* immutable; an EMPTY namespace is the finding "loader
# bypassed" (the claim fails because nothing was measured).
measure_kenv() {
	$KENV -q "$1" 2>/dev/null
}

# measure_word <gate> -- 1 iff the handover word of <gate> verifies against
# the WORD secret (elv_word_check ran in the prologue). Assumes Secure Boot
# with the owner db only: only the owner's loader can have produced it.
measure_word() {
	[ "$1" = "$ELV_GATE_LOADER" ] || return 0
	$KENV -q "loader.trust.$1.word" > /dev/null 2>&1 || return 0
	printf '%s\n' "$ELV_WORD_OK"
}

# measure_gate_clean <gate> -- 1 iff the loader gate published an empty
# failed list, 0 with a name in it, absent when the gate published nothing.
# The tells (Attempts, PromptWindow of kernelpost) are notes for the owner,
# not verdicts on the boot: a claim over this, bound to spool and mark,
# keeps them where the owner reads them.
measure_gate_clean() {
	local f
	f=$($KENV -q "loader.trust.$1.failed" 2>/dev/null) || return 0
	if [ -z "$f" ]; then printf '1\n'; else printf '0\n'; fi
}
# diagnose_gate_clean <gate> -- the failed list as published
diagnose_gate_clean() { $KENV -q "loader.trust.$1.failed" 2>/dev/null; }

# --- the tell classes (Konzepte/tell-klassen-und-aktionen.md): each
# measurement reads the loader's kenv and prints 1 when the tell is
# absent, 0 when it is there, nothing when the gate it reads published
# nothing -- a claim with expectation 1 falls exactly on the tell, and the
# policy bound to the gate narrows (lock, freeze, courier, shutdown).
# Every one assumes mac_bootlock keeps loader.trust.* immutable.

# elv_failed_has <gate> <claim> -- 0 iff the gate's failed list names the claim
elv_failed_has() {
	local f
	f=$($KENV -q "loader.trust.$1.failed" 2>/dev/null) || return 1
	case ",$f," in *",$2,"*) return 0 ;; esac
	return 1
}

# measure_class_identity <-> -- 1 iff no claim of class K1 (the platform's
# identity: board, keys, origin, ACPI, PCI, images, variables, the PCR
# bank, the soft PCR, the TPM and its key file, foreign variables) fell in
# any gate; 0 with one fallen; absent when no gate published a failed list
# elv_record_restarted -- 0 iff the gate that publishes the record says
# RecordValid fell: a chain that starts anew has no history for the tells
# that compare against the record (the restart is the finding, not them)
elv_record_restarted() {
	local g
	for g in $($KENV 2>/dev/null | $SED -n 's/^loader\.trust\.\([a-z]*\)\.record=.*/\1/p'); do
		elv_failed_has "$g" RecordValid && return 0
	done
	return 1
}
measure_class_identity() {
	local any=0 g f c
	for g in $($KENV 2>/dev/null | $SED -n 's/^loader\.trust\.\([a-z]*\)\.failed=.*/\1/p'); do
		any=1
		f=$($KENV -q "loader.trust.$g.failed" 2>/dev/null)
		for c in BoardIdentity SecureBootKeys Revocations LoadOrigin AcpiTables PciDevices LoadedImages EfiVariables GeliHeaders PartitionTables PcrBank SoftPcr TpmPresent TpmKeyfile EfiVarsForeign AcpiForeign ImagesForeign; do
			case ",$f," in *",$c,"*) printf '0\n'; return 0 ;; esac
		done
	done
	[ "$any" = 1 ] && printf '1\n'
}
# diagnose_class_identity -- every fallen K1 claim as gate:claim
diagnose_class_identity() {
	local g f c out=""
	for g in $($KENV 2>/dev/null | $SED -n 's/^loader\.trust\.\([a-z]*\)\.failed=.*/\1/p'); do
		f=$($KENV -q "loader.trust.$g.failed" 2>/dev/null)
		for c in BoardIdentity SecureBootKeys Revocations LoadOrigin AcpiTables PciDevices LoadedImages EfiVariables GeliHeaders PartitionTables PcrBank SoftPcr TpmPresent TpmKeyfile EfiVarsForeign AcpiForeign ImagesForeign; do
			case ",$f," in *",$c,"*) out="$out${out:+,}$g:$c" ;; esac
		done
	done
	printf '%s\n' "${out:-none}"
}

# measure_setup_factory <gate> -- 1 unless the gate (bootlock) reports
# SecureBoot AND SetupMode fallen together: the firmware's factory state
# (Secure Boot off, Setup Mode on), which the owner restores before the
# data pool opens; absent when the gate published nothing
measure_setup_factory() {
	$KENV -q "loader.trust.$1.failed" > /dev/null 2>&1 || return 0
	if elv_failed_has "$1" SecureBoot && elv_failed_has "$1" SetupMode; then printf '0\n'; else printf '1\n'; fi
}
diagnose_setup_factory() { $KENV -q "loader.trust.$1.failed" 2>/dev/null; }

# measure_storage_long <gate> -- 1 iff the storage gap the gate (recordlock)
# measured is at most four times the window loader.trust.storage.gap.max.days
# (a month instead of a week): after so long an absence the data pool
# stays closed until the owner looked; absent without the gap leaf or the window
measure_storage_long() {
	local gap max
	$KENV -q "loader.trust.$1.storage.gap" > /dev/null 2>&1 || return 0
	if elv_record_restarted; then printf '1\n'; return 0; fi
	gap=$($KENV -q "loader.trust.$1.storage.gap" 2>/dev/null | $SED -n 's/.*gap\.s=\([0-9]*\).*/\1/p')
	max=$($KENV -q loader.trust.storage.gap.max.days 2>/dev/null)
	[ -n "$gap" ] && [ -n "$max" ] || return 0
	if [ "$gap" -gt $((4 * max * 86400)) ]; then printf '0\n'; else printf '1\n'; fi
}
diagnose_storage_long() { printf '%s max.days=%s\n' "$($KENV -q "loader.trust.$1.storage.gap" 2>/dev/null)" "$($KENV -q loader.trust.storage.gap.max.days 2>/dev/null)"; }

# measure_smart_clone <gate> -- 1 iff the data units the NVMe read since
# the last boot (the gate's smart.step) stay below a thousand times the
# window loader.trust.smart.step.units.max: a disk read whole was cloned,
# and running it on serves only the one who holds the clone; absent
# without the step leaf or the window
measure_smart_clone() {
	local rd max
	rd=$($KENV -q "loader.trust.$1.smart.step" 2>/dev/null | $SED -n 's/.*units\.read\.diff=\([0-9]*\).*/\1/p')
	max=$($KENV -q loader.trust.smart.step.units.max 2>/dev/null)
	[ -n "$rd" ] && [ -n "$max" ] || return 0
	if [ "$rd" -gt $((1000 * max)) ]; then printf '0\n'; else printf '1\n'; fi
}
diagnose_smart_clone() { printf '%s units.max=%s\n' "$($KENV -q "loader.trust.$1.smart.step" 2>/dev/null)" "$($KENV -q loader.trust.smart.step.units.max 2>/dev/null)"; }

# measure_halt_foreign <gate> -- 1 unless the gate (recordlock) reports
# HaltQuiet fallen: passphrase attempts at our loader the owner did not
# make -- a mark and a courier, no stop; absent when the gate published nothing
measure_halt_foreign() {
	$KENV -q "loader.trust.$1.failed" > /dev/null 2>&1 || return 0
	if elv_failed_has "$1" HaltQuiet; then printf '0\n'; else printf '1\n'; fi
}
diagnose_halt_foreign() { printf 'count=%s sha256=%s expected=%s\n' "$($KENV -q "loader.trust.$1.halt.count" 2>/dev/null)" "$($KENV -q "loader.trust.$1.halt.sha256" 2>/dev/null)" "$($KENV -q "loader.trust.$1.halt.expected" 2>/dev/null)"; }

# measure_attempts_nonzero <gate> -- 1 iff the gate (kernelpost) counted no
# attempt beyond the owed prompts: a retyped passphrase or answer is human,
# the next boot shows it (mark); absent without the attempts leaf
measure_attempts_nonzero() {
	local a
	a=$($KENV -q "loader.trust.$1.attempts" 2>/dev/null) || return 0
	[ -n "$a" ] || return 0
	if [ "$a" -gt 0 ]; then printf '0\n'; else printf '1\n'; fi
}
diagnose_attempts_nonzero() { printf 'attempts=%s %s\n' "$($KENV -q "loader.trust.$1.attempts" 2>/dev/null)" "$($KENV -q "loader.trust.$1.time.prompt" 2>/dev/null)"; }

# measure_moved_repeat <gate> -- 1 unless the gate (tellwatch) reports
# FirmwareMoved fallen: a firmware state the chain already saw came back,
# which is a dump played back, not chance -- freeze and courier; absent
# when the gate published nothing
measure_moved_repeat() {
	$KENV -q "loader.trust.$1.failed" > /dev/null 2>&1 || return 0
	if elv_record_restarted; then printf '1\n'; return 0; fi
	if elv_failed_has "$1" FirmwareMoved; then printf '0\n'; else printf '1\n'; fi
}
diagnose_moved_repeat() { $KENV -q "loader.trust.$1.firmware.moving" 2>/dev/null; }

# measure_flag_taint <gate> -- the taint bit the handover word carried (0/1),
# only meaningful when the word verified
measure_flag_taint() {
	[ "$ELV_WORD_OK" = 1 ] || return 0
	printf '%s\n' "$ELV_TAINT"
}
# measure_flag_duress <gate> -- the duress bit the handover word carried
# (0/1), only meaningful when the word verified
measure_flag_duress() {
	[ "$ELV_WORD_OK" = 1 ] || return 0
	printf '%s\n' "$ELV_DURESS"
}
# measure_flag_prompted <gate> -- the prompted bit the handover word carried
# (0/1), only meaningful when the word verified
measure_flag_prompted() {
	[ "$ELV_WORD_OK" = 1 ] || return 0
	printf '%s\n' "$ELV_PROMPTED"
}
# measure_flag_unlocked <gate> -- the unlocked bit: the owner took a gate's
# unlock passphrase this boot (0/1), only meaningful when the word verified
measure_flag_unlocked() {
	[ "$ELV_WORD_OK" = 1 ] || return 0
	printf '%s\n' "$ELV_UNLOCKED"
}
# measure_flag_code <gate> -- the code bit: the TPM answered for this boot
# (0/1), only meaningful when the word verified
measure_flag_code() {
	[ "$ELV_WORD_OK" = 1 ] || return 0
	printf '%s\n' "$ELV_CODE"
}
# measure_flag_taint_open <gate> -- 1 iff the boot is tainted AND nobody
# unlocked it: a boot on a fallen gate without the owner's override. Taint
# with an unlock is not a custody failure but a note (unlock_note_act):
# the loader reports, earlboot judges . Absent without a word.
measure_flag_taint_open() {
	[ "$ELV_WORD_OK" = 1 ] || return 0
	if [ "$ELV_TAINT" = 1 ] && [ "$ELV_UNLOCKED" != 1 ]; then printf '1\n'; else printf '0\n'; fi
}

# measure_securelevel -- kern.securelevel as the kernel reports it
measure_securelevel() {
	$SYSCTL -n kern.securelevel 2>/dev/null
}

# measure_veriexec -- mac_veriexec state (loaded, active, enforce) as the
# kernel reports it; absent when the module is not loaded. An empty state
# string is the loaded module with no flag set: "inactive" (the claim
# once fell on every boot against an empty value). Assumes
# the kernel carries mac_veriexec.
measure_veriexec() {
	local s
	s=$($SYSCTL -n security.mac.veriexec.state 2>/dev/null) || return 0
	printf '%s\n' "${s:-inactive}"
}

# measure_bootlock -- 1 iff mac_bootlock is loaded (loader.trust.* immutable)
measure_bootlock() {
	if $KLDSTAT -q -m mac_bootlock 2>/dev/null; then printf '1\n'; else printf '0\n'; fi
}

# measure_rootdev -- the mounted root as the kernel reports it
measure_rootdev() {
	$SYSCTL -n vfs.root.mountfrom 2>/dev/null || $KENV -q vfs.root.mountfrom 2>/dev/null
}

# measure_kernel_ident -- kernel identity (osrelease + ident), one line
measure_kernel_ident() {
	printf '%s %s\n' "$($SYSCTL -n kern.osrelease 2>/dev/null)" "$($SYSCTL -n kern.ident 2>/dev/null)"
}

# measure_book <gate> -- 1 iff the counter the loader published is exactly
# the book's last counter + 1 (the book is what book_act keeps under
# $ELV_STATE/book); 1 as well on the very first run (no book yet)
measure_book() {
	local c last
	c=$($KENV -q "loader.trust.$1.counter" 2>/dev/null) || return 0
	[ -n "$c" ] || return 0
	if [ -f "$ELV_STATE/book" ]; then
		last=$($TAIL -1 "$ELV_STATE/book" | $CUT -d' ' -f1)
		if [ "$c" = $((last + 1)) ]; then printf '1\n'; else printf '0\n'; fi
	else
		printf '1\n'
	fi
}

# measure_heartbeat <max-age-seconds> -- 1 iff elvbootd's runtime watch left
# a heartbeat younger than <max-age>; 0 when older; absent when none ever
measure_heartbeat() {
	local now stamp
	[ -f "$ELV_STATE/heartbeat" ] || return 0
	now=$($DATE +%s)
	stamp=$($STAT -f %m "$ELV_STATE/heartbeat" 2>/dev/null) || return 0
	if [ $((now - stamp)) -le "$1" ]; then printf '1\n'; else printf '0\n'; fi
}

# measure_pcr_agree -- 1 iff the sha256 over the PCRs of loader.trust.pcr.require
# (the loader's selection; 0..7 without the leaf) of the SHA256 bank,
# read from the TPM here, equals what the loader published as its PcrBank
# (loader.trust.<gate>.pcr.sha256, whichever gate the stage bound it to): the TPM itself against the loader's
# word, a witness the loader cannot forge. 0 on disagreement; absent when
# the loader published nothing or the TPM cannot be read. Assumes
# tpm2-tools (tpm2_pcrread) and /dev/tpm0 -- the tpm driver loaded.
measure_pcr_agree() {
	local said mine t sel
	said=$($KENV | $SED -n 's/^loader\.trust\.[a-z0-9_]*\.pcr\.sha256="\(.*\)"$/\1/p' | $HEAD -n1)
	[ -n "$said" ] || return 0
	sel=$($KENV -q loader.trust.pcr.require 2>/dev/null); sel=${sel:-0,1,2,3,4,5,6,7}
	t=$($MKTEMP) || return 0
	if $TPM2_PCRREAD -Q -o "$t" "sha256:$sel" 2>/dev/null; then
		mine=$($SHA256 -q "$t" 2>/dev/null)
	fi
	$RM -f "$t"
	[ -n "$mine" ] || return 0
	[ "$mine" = "$said" ] && printf '1\n' || printf '0\n'
}

# measure_images_expected -- 1 iff the LoadedImages digest the loader
# published (loader.trust.<gate>.images.sha256, over the stage's image set)
# equals ELV_IMAGES_EXPECTED, the stage's baseline LOADER_TRUST_IMAGES_DIGEST
# at generation time: the second witness, the loader's word against the
# stage's. 0 on disagreement; absent when either side is missing. Assumes
# the constant rendered by stage earlboot mk from the baseline.
measure_images_expected() {
	local said
	said=$($KENV | $SED -n 's/^loader\.trust\.[a-z0-9_]*\.images\.sha256="\(.*\)"$/\1/p' | $HEAD -n1)
	[ -n "$said" ] && [ -n "$ELV_IMAGES_EXPECTED" ] || return 0
	[ "$said" = "$ELV_IMAGES_EXPECTED" ] && printf '1\n' || printf '0\n'
}

# measure_efivar <GUID-NAME> -- sha256 of an EFI variable's binary value
# (BootOrder, BootNext, the owner's marker). Assumes efivar(8) and a
# firmware that exposes the variable at runtime.
measure_efivar() {
	$EFIVAR --no-name --name "$1" --binary 2>/dev/null | $SHA256 -q 2>/dev/null
}

# measure_file_sha256 <path> -- sha256 of a file; absent when unreadable
measure_file_sha256() {
	[ -r "$1" ] || return 0
	$SHA256 -q "$1" 2>/dev/null
}

# measure_manifest <manifest> -- 1 iff every file the manifest lists matches
# its sha256 (lines "<path> sha256=<hex> ..." as libsecureboot writes them,
# paths resolved from the manifest's directory); 0 on any mismatch or
# missing file; absent when the manifest is unreadable
measure_manifest() {
	local dir line path want have bad=0 n=0
	[ -r "$1" ] || return 0
	dir=$($DIRNAME "$1")
	while IFS= read -r line; do
		case "$line" in ""|\#*) continue ;; esac
		path=${line%% *}
		want=$(printf '%s\n' "$line" | $SED -n 's/.*sha256=\([0-9a-f]*\).*/\1/p')
		[ -n "$want" ] || continue
		n=$((n + 1))
		case "$path" in /*) ;; *) path="$dir/$path" ;; esac
		have=$($SHA256 -q "$path" 2>/dev/null) || { bad=1; continue; }
		[ "$have" = "$want" ] || bad=1
	done < "$1"
	[ "$n" -gt 0 ] || return 0
	if [ "$bad" -eq 0 ]; then printf '1\n'; else printf '0\n'; fi
}

# measure_esp_digest <file> -- sha256 of <file> (e.g. EFI/BOOT/BOOTX64.EFI)
# on the boot medium's ESP ($ELV_ESP), mounted read-only for the read.
# Assumes the medium is attached and the ESP is FAT.
measure_esp_digest() {
	local mnt out
	[ -n "$ELV_ESP" ] && [ -c "/dev/$ELV_ESP" ] || return 0
	mnt=$($MKTEMP -d) || return 0
	if $MOUNT -t msdosfs -o ro "/dev/$ELV_ESP" "$mnt" 2>/dev/null; then
		out=$($SHA256 -q "$mnt/$1" 2>/dev/null)
		$UMOUNT "$mnt" 2>/dev/null
	fi
	$RMDIR "$mnt" 2>/dev/null
	[ -n "$out" ] && printf '%s\n' "$out"
}

# measure_smart <nvmeN> -- the controller's power-cycle count (SMART log
# page 2), a counter no host command resets. Assumes an NVMe controller.
measure_smart() {
	$NVMECONTROL logpage -p 2 "$1" 2>/dev/null | $AWK -F: '/^Power cycles:/ { gsub(/[ \t]/, "", $2); print $2; exit }'
}

# measure_smart_step <nvmeN> -- 1 iff the power-cycle count is exactly the
# book's last value + 1 (the anti-rollback anchor of the NVRAM record);
# 1 on the first run
measure_smart_step() {
	local c last
	c=$(measure_smart "$1")
	[ -n "$c" ] || return 0
	if [ -f "$ELV_STATE/smart-$1" ]; then
		last=$($CAT "$ELV_STATE/smart-$1")
		if [ "$c" = $((last + 1)) ]; then printf '1\n'; else printf '0\n'; fi
	else
		printf '1\n'
	fi
}

# measure_smart_quiet <nvmeN> -- 1 iff no power cycle happened without a
# recorded boot: the controller's power-cycle count equals the one
# book_act recorded at this boot ($ELV_STATE/smart-<nvmeN>), and the boot
# the book last recorded is the one the loader published (its counter is
# the book's last line). The runtime twin of measure_smart_step -- that one
# belongs to the boot (exactly one step since the previous boot), this one
# to the day (none since the boot): a day without a reboot passes, a power
# cycle that never reached earlboot fails. Absent without a book entry.
measure_smart_quiet() {
	local now last c
	now=$(measure_smart "$1")
	[ -n "$now" ] || return 0
	[ -f "$ELV_STATE/smart-$1" ] && [ -f "$ELV_STATE/book" ] || return 0
	last=$($CAT "$ELV_STATE/smart-$1")
	c=$($KENV -q "loader.trust.$ELV_GATE_LOADER.counter" 2>/dev/null) || c=""
	if [ "$now" != "$last" ]; then printf '0\n'; return 0; fi
	if [ -n "$c" ] && [ "$c" != "$($TAIL -1 "$ELV_STATE/book" | $CUT -d' ' -f1)" ]; then printf '0\n'; return 0; fi
	printf '1\n'
}

# measure_answer <gate> -- the sentinel's salted answer hash (classification
# is the expectation's value: one claim per answer class)
measure_answer() {
	$KENV -q "loader.trust.$1.answer" 2>/dev/null
}

# measure_answer_first <gate> -- the salted hash of the answer's first character
measure_answer_first() {
	$KENV -q "loader.trust.$1.answer.first" 2>/dev/null
}

# measure_answer_matched <gate> -- 1 iff an answer class of this run matched
# (answer_matched_act fired), else 0. The catch-all class: bound AFTER the
# word classes, its when_fail is "an answer was given, or none, and no word
# we know" -- leer and wrong alike. Assumes the templates all carry
# answer_matched_act.
measure_answer_matched() {
	printf '%s\n' "${ELV_ANSWER_MATCHED:-0}"
}

# --- diagnostics ---

# diagnose_kenv -- the loader.trust.* publications as one line
diagnose_kenv() { $KENV 2>/dev/null | $GREP "^loader\.trust\." | $TR '\n' ' '; }
# diagnose_word -- ok/taint/duress/prompted as the word check learned them
diagnose_word() { printf 'ok=%s taint=%s duress=%s prompted=%s unlocked=%s code=%s\n' "$ELV_WORD_OK" "$ELV_TAINT" "$ELV_DURESS" "$ELV_PROMPTED" "$ELV_UNLOCKED" "$ELV_CODE"; }
# diagnose_book -- the book's last line (counter and stamp)
diagnose_book() { [ -f "$ELV_STATE/book" ] && $TAIL -1 "$ELV_STATE/book"; }
# diagnose_smart <nvmeN> -- power cycles, power-on hours, unsafe shutdowns
diagnose_smart() { $NVMECONTROL logpage -p 2 "$1" 2>/dev/null | $GREP -E '^Power cycles:|^Power on hours:|^Unsafe shutdowns:' | $TR -s ' \t' ' ' | $TR '\n' ';'; }

# --- the time anchors: the runtime side of the loader's tells ---

# measure_unsafe_grew <gate> -- 1 iff the NVMe's unsafe-shutdown count did
# NOT grow since the record, as the loader published it under
# loader.trust.<gate>.unsafe ("current/recorded", the tell UnsafeStep);
# absent when the loader published nothing. Assumes: the tells gate carries
# the claim (gate tellwatch, workflow time-anchor).
measure_unsafe_grew() {
	local v now rec
	v=$($KENV -q "loader.trust.$1.unsafe" 2>/dev/null) || return 0
	case "$v" in */*) ;; *) return 0 ;; esac
	now=${v%%/*}; rec=${v##*/}
	if [ "$now" = "$rec" ]; then printf '1\n'; else printf '0\n'; fi
}
# diagnose_unsafe_grew <gate> -- current/recorded as published
diagnose_unsafe_grew() { $KENV -q "loader.trust.$1.unsafe" 2>/dev/null; }

# measure_marker_kept <gate> -- 1 iff BootMarker did not fall in <gate>
# (bootlock): the marker elvbootd set at the last clean shutdown was in
# place. 0 = the last shutdown was not a clean one (or the NVRAM lost it, as
# after a CMOS battery pull). Absent when the gate published no verdict.
measure_marker_kept() {
	local f
	f=$($KENV -q "loader.trust.$1.failed" 2>/dev/null) || return 0
	case ",$f," in *,BootMarker,*) printf '0\n' ;; *) printf '1\n' ;; esac
}
diagnose_marker_kept() { $KENV -q "loader.trust.$1.failed" 2>/dev/null; }
