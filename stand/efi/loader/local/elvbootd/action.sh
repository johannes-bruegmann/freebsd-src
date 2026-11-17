#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Johannes Brügmann
#
# elvbootd -- the runtime action catalog (contract: earlboot/policy.sh).
# The generated hooks carry earlboot's palette as well (log, console, spool,
# mark, freeze, persist, courier, beacon, attest, reauth, quarantine,
# shutdown, poweroff, lock, disarm, degrade); these are the runtime-only
# ones. Every action states what it assumes.

# heartbeat_act -- the watch ran: touch the heartbeat earlboot claims at the
# next boot, and remember the chain link the loader published this boot
heartbeat_act() {
	$MKDIR -p "$ELV_STATE"
	$TOUCH "$ELV_STATE/heartbeat"
}

# verified_act <gate> -- the positive booking of a tested medium:
# replace the untested note of the medium with a verified file naming the
# exact stand (loader sha256 + manifest sha256). Assumes the ESP is mounted
# read-only for the read and the medium is THE anchor (a MEDIA claim passed).
verified_act() {
	local mnt l m
	[ -n "$ELV_ESP" ] && [ -c "/dev/$ELV_ESP" ] || return 0
	mnt=$($MKTEMP -d) || return 0
	if $MOUNT -t msdosfs -o ro "/dev/$ELV_ESP" "$mnt" 2>/dev/null; then
		l=$($SHA256 -q "$mnt/EFI/BOOT/BOOTX64.EFI" 2>/dev/null)
		$UMOUNT "$mnt" 2>/dev/null
	fi
	$RMDIR "$mnt" 2>/dev/null
	m=$($SHA256 -q /boot/manifest 2>/dev/null)
	$MKDIR -p "$ELV_STATE"
	printf 'loader=%s manifest=%s %s\n' "$l" "$m" "$($DATE -u +%Y-%m-%dT%H:%M:%SZ)" > "$ELV_STATE/verified"
	$RM -f "$ELV_STATE/untested"
}

# compare_media_act <gate> -- log the loader on the medium against the
# digest elebake deployed ($ELV_LOADER_DIGEST); a mismatch is spooled
compare_media_act() {
	local have
	have=$(measure_esp_digest EFI/BOOT/BOOTX64.EFI)
	if [ -n "$have" ] && [ "$have" != "$ELV_LOADER_DIGEST" ]; then
		GATE_VERDICT=fail; FAILED="$FAILED media-loader"
		spool_act "$1"
	fi
}

# replay_act <gate> -- re-log the lines earlboot kept while syslogd was not
# up ($ELV_STATE/pending-log, one finding per line), then drop the file.
# Bound in the runtime gate of STARTUP, after syslogd (rc.d: REQUIRE
# NETWORKING). The lines carry their own timestamps.
replay_act() {
	local f="$ELV_STATE/pending-log" line
	[ -f "$f" ] || return 0
	while IFS= read -r line; do
		[ -n "$line" ] && $LOGGER -t elvboot -p security.notice "$line"
	done < "$f"
	$RM -f "$f"
}

# notice_act <gate> -- what earlboot wanted the owner to see on the console
# ($ELV_STATE/pending-console) goes into /var/run/motd, which every login
# prints; then the file is dropped. motd(8) regenerates /var/run/motd at
# every boot from /etc/motd.template, so the notice lives one boot.
notice_act() {
	local f="$ELV_STATE/pending-console"
	[ -f "$f" ] || return 0
	{ printf '\nelvboot -- findings of this boot:\n'; $SED 's/^/  /' "$f"; printf '\n'; } >> /var/run/motd 2>/dev/null
	$RM -f "$f"
}

# summary_act <gate> -- one readable syslog line per boot: the loader's
# gates (passed/failed), the record (counter, chain), the TPM key file, the
# prompts, earlboot's custody verdict. Reads kenv and the appraisal; says
# nothing of duress (the word carries that, the counter is the trace).
summary_act() {
	local gates="" failed="" g f rec tpm att custody
	for g in bootlock loaderlock inventory strictwatch kernellock recordlock tellwatch kernelpost; do
		f=$($KENV -q "loader.trust.$g.failed" 2>/dev/null) || continue
		if [ -z "$f" ]; then gates="$gates $g:pass"; else gates="$gates $g:fail($f)"; failed="$failed $g"; fi
	done
	rec=$($KENV -q loader.trust.recordlock.record 2>/dev/null)
	tpm=$($KENV -q loader.trust.recordlock.tpm.keyfile 2>/dev/null | $SED 's/,unsealed.*//; s/.*key=//')
	att=$($KENV -q loader.trust.kernelpost.attempts 2>/dev/null)
	custody=$($SED -n 's/^gate=custody verdict=//p' "$ELV_STATE/appraisal-custody" 2>/dev/null)
	$LOGGER -t elvboot -p security.notice "boot summary: gates=[${gates# }] record=[${rec:-none}] tpm.key=${tpm:-none} attempts=${att:-?} custody=${custody:-none}"
}

# kenv_act -- the loader's kenv of this boot, kept under
# $ELV_STATE/boots/<stamp>-<counter>.kenv: the first run of a boot
# (STARTUP) writes it -- the header names the counter, the time and the
# sha256 of the newest earlier snapshot, so a rewritten past breaks the
# chain -- and every later run of the same boot (SHUTDOWN) appends the
# session's appraisals and the spool lines since the boot under
# '# elvbootd at=<time>' -- without the sentinel's answer hashes (.answer,
# .answer.first: salted with a salt that is on the card, eight bits of
# preimage for the first; the owner's class of answer is nobody's to read
# from a file). The stamp leads the name and is the kernel's boot time
# (kern.boottime): every run of one boot computes the same name, so the
# later runs find their file by name alone, and a counter that starts at
# 1 again when the record chain starts anew never lands in the file of an
# older boot that carried the same counter; the stamp keeps the order.
# Without a boot time (the replay's mocks) the stamp is the time of the
# run and the file is found by its counter, as before.
# The 200 newest stay. Assumes the loader published the counter (book_act's
# leaf); without it the stamp alone names the file and no later run finds it.
kenv_act() {
	local c d f n iso prev a since bt stamp
	c=$($KENV -q "loader.trust.$ELV_GATE_LOADER.counter" 2>/dev/null)
	d="$ELV_STATE/boots"
	iso=$($DATE -u +%Y-%m-%dT%H:%M:%SZ)
	$MKDIR -p "$d"
	bt=$($SYSCTL -n kern.boottime 2>/dev/null | $SED 's/^{ sec = \([0-9]*\),.*/\1/')
	case "$bt" in
	''|*[!0-9]*) bt=""; stamp=$($DATE -u +%Y%m%dT%H%M%SZ) ;;
	*) stamp=$($DATE -u -r "$bt" +%Y%m%dT%H%M%SZ) ;;
	esac
	f=""
	if [ -n "$c" ]; then
		if [ -f "$d/$stamp-$c.kenv" ]; then
			f="$d/$stamp-$c.kenv"
		elif [ -z "$bt" ]; then
			f=$($FIND "$d" -type f -name "[0-9]*T[0-9]*Z-$c.kenv" | $SORT | $TAIL -n 1)
		fi
	fi
	if [ -n "$f" ]; then
		since=$($HEAD -n 1 "$f" | $SED 's/.* at=\([^ ]*\).*/\1/')
		{
			printf '# elvbootd at=%s\n' "$iso"
			for a in $($FIND "$ELV_STATE" -maxdepth 1 -type f -name 'appraisal-*' | $SORT); do
				printf '# %s\n' "${a##*/}"
				$CAT "$a"
			done
			printf '# spool since %s\n' "$since"
			[ -f "$ELV_STATE/spool" ] && $AWK -v s="$since" '$1 >= s' "$ELV_STATE/spool"
		} >> "$f"
		return 0
	fi
	prev=$($FIND "$d" -type f -name '[0-9]*T[0-9]*Z-*.kenv' | $SORT | $TAIL -n 1)
	{
		printf '# counter=%s at=%s prev=%s\n' "${c:-none}" "$iso" "${prev:+$($SHA256 -q "$prev")}"
		$KENV | $GREP '^loader\.trust\.' | $GREP -v '\.answer\(\.first\)\{0,1\}='
	} > "$d/$stamp-${c:-0}.kenv"
	n=$($FIND "$d" -type f -name '[0-9]*T[0-9]*Z-*.kenv' | $WC -l | $TR -d ' ')
	[ "$n" -gt 200 ] || return 0
	$FIND "$d" -type f -name '[0-9]*T[0-9]*Z-*.kenv' | $AWK -F/ '{ print $NF }' | $SORT | $HEAD -n $((n - 200)) | while IFS= read -r f; do
		$RM -f "$d/$f"
	done
}

# mail_act -- the snapshot of this boot by mail, to the owner's address in
# the stage (ELV_MAIL_TO, the engine's ELEBAKE_MAIL_TO; empty: nothing is
# sent). Bound after kenv_act in the same phase it mails the file kenv_act
# wrote or appended: at STARTUP the loader's leaves with the chain header
# (counter, time, sha256 of the predecessor), at SHUTDOWN the same file
# with the session's appraisals and spool lines under it. One mail per run,
# the subject "<host>: elvboot[<phase>]: boot <counter> <stamp>", the body
# the file as it is -- the mail is a copy of the record at that moment, the
# receiving mailbox keeps the time of arrival, the chain header ties the
# mails of consecutive boots together. Delivery is the host's MTA
# (sendmail -t -oi, dma on this host: queued when the smarthost is away,
# so the SHUTDOWN mail leaves with the next boot). The file is found as
# kenv_act finds it: by the kernel's boot time and the counter, by the
# counter alone in the replay. Assumes kenv_act ran first; without its file
# nothing is sent.
mail_act() {
	local c d f bt stamp
	[ -n "$ELV_MAIL_TO" ] || return 0
	c=$($KENV -q "loader.trust.$ELV_GATE_LOADER.counter" 2>/dev/null)
	d="$ELV_STATE/boots"
	bt=$($SYSCTL -n kern.boottime 2>/dev/null | $SED 's/^{ sec = \([0-9]*\),.*/\1/')
	case "$bt" in
	''|*[!0-9]*) bt=""; stamp=$($DATE -u +%Y%m%dT%H%M%SZ) ;;
	*) stamp=$($DATE -u -r "$bt" +%Y%m%dT%H%M%SZ) ;;
	esac
	f="$d/$stamp-${c:-0}.kenv"
	if [ ! -f "$f" ] && [ -z "$bt" ] && [ -n "$c" ]; then
		f=$($FIND "$d" -type f -name "[0-9]*T[0-9]*Z-$c.kenv" | $SORT | $TAIL -n 1)
	fi
	[ -n "$f" ] && [ -f "$f" ] || return 0
	{
		printf 'To: %s\nSubject: %s: elvboot[%s]: boot %s %s\n\n' "$ELV_MAIL_TO" "$($HOSTNAME -s)" "$ELV_PHASE" "${c:-none}" "${f##*/}"
		$CAT "$f"
	} | $SENDMAIL -t -oi
}

# witness_anchor_act <gate> -- the production's own reading of the
# witness anchor: the table the loader published this boot
# (loader.trust.inventory.witnesses and the .witness.<name>.medium/.digest
# leaves, hashed as "<name>:<medium>:<digest>\n" in that order) against the
# NV index loader.trust.tpm.witness.nv, read here, not taken from the
# loader's verdict. A differing index is a failed claim of this gate
# (spooled); an index that does not read (no TPM, undefined) is logged as
# absent. Assumes the stage names the index; without it nothing runs.
witness_anchor_act() {
	local idx names n have want
	idx=$($KENV -q loader.trust.tpm.witness.nv 2>/dev/null) || return 0
	names=$($KENV -q loader.trust.inventory.witnesses 2>/dev/null) || return 0
	[ -n "$idx" ] && [ -n "$names" ] || return 0
	have=$(for n in $(printf '%s' "$names" | $TR ',' ' '); do
		printf '%s:%s:%s\n' "$n" "$($KENV -q "loader.trust.inventory.witness.$n.medium" 2>/dev/null)" "$($KENV -q "loader.trust.inventory.witness.$n.digest" 2>/dev/null)"
	done | $OPENSSL dgst -sha256 | $SED 's/.*= //')
	TPM2TOOLS_TCTI=device:/dev/tpm0; export TPM2TOOLS_TCTI
	want=$($TPM2_NVREAD "$idx" 2>/dev/null | $OD -An -tx1 | $TR -d ' \n')
	if [ -z "$want" ]; then
		$LOGGER -t elvboot -p security.notice "witness anchor absent (index $idx does not read): the table of this boot is $have"
	elif [ "$want" = "$have" ]; then
		$LOGGER -t elvboot -p security.notice "witness anchor match: $have"
	else
		GATE_VERDICT=fail; FAILED="$FAILED witness-anchor"
		spool_act "$1"
		$LOGGER -t elvboot -p security.notice "witness anchor DIFFERS: the index holds $want, this boot's table is $have"
	fi
}

# smart_anchor_act <gate> -- SHUTDOWN: what the next boot must find
# in the shutdown index -- the NVMe's power-on hours, data units read and
# written, the medium's letter -- written under the cap PCR's CAPPED state
# (the loader capped it after its own anchor write; only the runtime can
# write here), then the PCR is extended once more so nothing after this
# hook can rewrite it. The loader's SmartStep compares at the next boot:
# a boot's worth of difference passes, a clone of the disks does not.
# Layout = struct record_anchor (record.h): three u64 little endian, the
# letter, seven zero bytes, sha256 over those 32 bytes. Reads the leafs
# from kenv; without them, or without the tools, nothing is written
# (SmartStep stays absent). Assumes an NVMe controller nvme0 and tpm2-tools.
smart_anchor_act() {
	local idx cap hours rd wr medium body tag f s
	idx=$($KENV -q loader.trust.tpm.shutdown.nv 2>/dev/null) || return 0
	cap=$($KENV -q loader.trust.tpm.cap.pcr 2>/dev/null) || return 0
	[ -n "$idx" ] && [ -n "$cap" ] || return 0
	[ -c /dev/nvme0 ] || return 0
	hours=$($NVMECONTROL logpage -p 2 nvme0 2>/dev/null | $AWK -F: '/^Power on hours:/ { gsub(/[ \t]/, "", $2); print $2; exit }')
	rd=$($NVMECONTROL logpage -p 2 nvme0 2>/dev/null | $AWK -F: '/^Data units \(512,000 byte\) read:/ { gsub(/[ \t]/, "", $2); print $2; exit }')
	wr=$($NVMECONTROL logpage -p 2 nvme0 2>/dev/null | $AWK -F: '/^Data units written:/ { gsub(/[ \t]/, "", $2); print $2; exit }')
	[ -n "$hours" ] && [ -n "$rd" ] && [ -n "$wr" ] || return 0
	medium=$($KENV -q loader.trust.tellwatch.medium 2>/dev/null | $SED -n 's/.*now=\(.\).*/\1/p')
	[ "$medium" = - ] && medium=""
	$MKDIR -p "$ELV_STATE"
	f="$ELV_STATE/shutdown-anchor.bin"; s="$ELV_STATE/shutdown-anchor.session"
	body=$($AWK -v a="$hours" -v b="$rd" -v c="$wr" -v m="$medium" 'BEGIN {
		n = a; for (i = 0; i < 8; i++) { printf "\\%03o", n % 256; n = int(n / 256) }
		n = b; for (i = 0; i < 8; i++) { printf "\\%03o", n % 256; n = int(n / 256) }
		n = c; for (i = 0; i < 8; i++) { printf "\\%03o", n % 256; n = int(n / 256) }
		if (m == "") printf "\\000"; else for (i = 1; i <= 26; i++) if (substr("abcdefghijklmnopqrstuvwxyz", i, 1) == m) printf "\\%03o", 96 + i
		for (i = 0; i < 7; i++) printf "\\000" }')
	# shellcheck disable=SC2059
	printf "$body" > "$f"
	printf "$body" | $OPENSSL dgst -sha256 -binary >> "$f"
	TPM2TOOLS_TCTI=device:/dev/tpm0; export TPM2TOOLS_TCTI
	if $TPM2_STARTAUTHSESSION --policy-session --session="$s" 2>/dev/null &&
	    $TPM2_POLICYPCR --session="$s" --pcr-list="sha256:$cap" >/dev/null 2>&1 &&
	    $TPM2_NVWRITE "$idx" --auth="session:$s" --input="$f" 2>/dev/null; then
		$TPM2_FLUSHCONTEXT "$s" 2>/dev/null
		$TPM2_PCREXTEND "$cap:sha256=e77d35bc1f1b86c4267bfba0d4b874afad6ebc964b8367b05b817ee557a70e8f" 2>/dev/null
		$LOGGER -t elvboot -p security.notice "shutdown anchor written: hours=$hours read=$rd written=$wr medium=${medium:--}"
	else
		$TPM2_FLUSHCONTEXT "$s" 2>/dev/null
		$LOGGER -t elvboot -p security.notice "shutdown anchor NOT written (index $idx, pcr $cap): the next boot's SmartStep will fall"
	fi
	$RM -f "$f" "$s"
}

# sentinel_act <gate> -- the runtime watchdog: no persisted appraisal of
# THIS boot means earlboot never ran (or was removed) -- itself a finding.
# earlboot persists under the name of ITS gate (appraisal-custody), which
# elvbootd does not know; so the question is whether any appraisal is
# younger than the kernel's boot time (kern.boottime). the
# old test looked for appraisal-<loader gate> and failed every boot.
sentinel_act() {
	local boot="" f
	boot=$($SYSCTL -n kern.boottime 2>/dev/null | $SED 's/^{ sec = \([0-9]*\),.*/\1/')
	case "$boot" in ''|*[!0-9]*) boot=0 ;; esac
	# no glob: the generated script runs under set -f
	for f in $($FIND "$ELV_STATE" -maxdepth 1 -type f -name 'appraisal-*' 2>/dev/null); do
		[ "$($STAT -f %m "$f" 2>/dev/null || echo 0)" -ge "$boot" ] && return 0
	done
	GATE_VERDICT=fail; FAILED="$FAILED earlboot-missing"
	spool_act "$1"
	mark_act "$1"
}

# fascist_log_act <gate> -- the forensic full record: kenv, dmesg, mounts,
# processes, sockets, signed, into $ELV_STATE/forensic. Off-host delivery
# by courier/attest. Assumes disk space and gpg.
fascist_log_act() {
	local d
	d="$ELV_STATE/forensic/$($DATE -u +%Y%m%dT%H%M%SZ)-$1"
	$MKDIR -p "$d"
	$KENV > "$d/kenv" 2>/dev/null
	$DMESG > "$d/dmesg" 2>/dev/null
	$MOUNT > "$d/mount" 2>/dev/null
	$PS auxww > "$d/ps" 2>/dev/null
	$SOCKSTAT > "$d/sockstat" 2>/dev/null
	$GPART show > "$d/gpart" 2>/dev/null
	$EFIVAR -l > "$d/efivars" 2>/dev/null
	(cd "$d" && $FIND . -type f | LC_ALL=C $SORT | $XARGS $SHA256 -r) > "$d.sha256" 2>/dev/null
	$GPG --batch --yes --clearsign "$d.sha256" > /dev/null 2>&1
	$CHFLAGS -R sappnd "$d" 2>/dev/null
}

# inventory_record_act <gate> -- the loader's inventory lists (kenv
# loader.trust.list.*: one entry per ACPI table and per non-volatile EFI
# variable, each with its own digest) into $ELV_STATE/inventory/<boot time>,
# so boots can be compared and the entries the firmware rewrites can be
# named before a claim's scope is decided (record first, decide
# after). Assumes a loader of this fork published the lists.
inventory_record_act() {
	local t
	t=$($KENV -q loader.trust.kernellock.time.now 2>/dev/null | $SED 's/,.*//; s/[-:]//g')
	[ -n "$t" ] || t=$($DATE +%Y%m%dT%H%M%S)
	$MKDIR -p "$ELV_STATE/inventory"
	$KENV | $GREP '^loader\.trust\.list\.' > "$ELV_STATE/inventory/$t"
}

# marker_heal_act <gate> -- put the boot marker back into the load option
# before the next boot: the value from $ELV_MARKER_FILE (0400 root, placed
# by elebake stage marker install; never inside a hook), the same byte
# surgery as elebake stage marker write (header, description and device
# path kept, "RC <token>" NUL appended), the finding spooled. Bound in
# SHUTDOWN behind a failed marker claim: the firmware shortens the entry
# after a boot from another medium, the loader's BootMarker claim would
# fall at the next boot -- the heal keeps the boot silent and the finding
# visible; a tamper is still measured at boot, before any heal.
# Assumes efivar(8) can write the variable (root, /dev/efi).
marker_heal_act() {
	local g v m t new size fplen desclen off
	[ -n "$ELV_MARKER_VAR" ] && [ -r "$ELV_MARKER_FILE" ] || return 0
	g=8be4df61-93ca-11d2-aa0d-00e098032b8c; v=$ELV_MARKER_VAR
	m=$($HEAD -n1 "$ELV_MARKER_FILE")
	[ -n "$m" ] || return 0
	t=$($MKTEMP) || return 0
	if ! $EFIVAR --no-name --name "$g-$v" --binary > "$t" 2>/dev/null; then
		$RM -f "$t"; return 0
	fi
	size=$($WC -c < "$t" | $TR -d ' ')
	fplen=$($OD -An -tu1 -j4 -N2 "$t" | $AWK '{print $1 + $2*256}')
	desclen=$($OD -An -tu1 -j6 "$t" | $AWK '{for (i = 1; i <= NF; i++) v[n++] = $i} END {for (k = 0; k + 1 < n; k += 2) if (v[k] == 0 && v[k+1] == 0) {print k + 2; exit}}')
	off=$((6 + ${desclen:-0} + ${fplen:-0}))
	if [ -z "$fplen" ] || [ -z "$desclen" ] || [ "$off" -le 6 ] || [ "$off" -gt "$size" ]; then
		$RM -f "$t"; return 0
	fi
	new=$($MKTEMP) || { $RM -f "$t"; return 0; }
	$DD if="$t" of="$new" bs=1 count="$off" 2>/dev/null
	printf 'RC %s' "$m" >> "$new"
	$DD if=/dev/zero bs=1 count=1 2>/dev/null >> "$new"
	if $EFIVAR --write --name "$g-$v" < "$new" 2>/dev/null; then
		FAILED="$FAILED marker-healed"
	else
		FAILED="$FAILED marker-heal-failed"
	fi
	$RM -f "$t" "$new"
	spool_act "$1"
}

# reprovision_act <gate> -- after a deliberate change: leave the note that
# tells the owner (and elebake stage status) that the baselines are stale
reprovision_act() {
	$MKDIR -p "$ELV_STATE"
	elv_finding "$1" > "$ELV_STATE/reprovision"
}
