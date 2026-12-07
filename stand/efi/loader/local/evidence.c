/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * evidence.c -- the ledger of this boot (evidence.h).
 */

#include <stand.h>
#include <string.h>

#include <efi.h>

#include "measurement.h"
#include "claim.h"
#include "gate.h"
#include "evidence.h"
#include "record.h"		/* RECORD_F_* */

static struct evidence E;

const struct evidence *
evidence(void)
{
	return (&E);
}

void
evidence_args(int argc, CHAR16 *argv[])
{
	if (E.argv == NULL && argv != NULL) {
		E.argc = argc;
		E.argv = argv;
	}
}

void
evidence_note_appraisal(unsigned int phase, const struct appraisal *a)
{
	struct evidence_entry *e;
	const struct claim *c;
	const struct claim_result *r;

	if (E.ngates >= EVIDENCE_GATES_MAX) {
		/*
		 * No room for the entry: the verdict still counts (LedgerFailed
		 * sees it), the names and the reveal words do not -- an
		 * overflow is a configuration that outgrew the ledger, and a
		 * silent one would hide a fallen gate.
		 */
		E.overflow = true;
		if (a->verdict == VERDICT_FAIL)
			E.failed_gates++;
		return;
	}
	e = &E.gates[E.ngates++];
	e->phase = phase;
	e->gate = a->gate->name;
	e->verdict = a->verdict;
	e->failed = e->skipped = 0;
	for (c = a->gate->claims, r = a->results; c->measure != NULL; c++, r++) {
		if (r->verdict == VERDICT_FAIL)
			e->failed++;
		else if (r->verdict == VERDICT_SKIP)
			e->skipped++;
	}
	/*
	 * The verdict stays FAIL when nothing was checked (gate.c: silence is
	 * not trust, when_fail fires), but the ledger counts only a gate that
	 * saw a claim FAIL: a gate whose every claim was skipped -- the answer
	 * classes on a boot without a prompt -- is unmeasured, not broken, and
	 * the book says "skipped", not "failed". Counting is measurement;
	 * TAINTING is a decision, taint_act's alone (a mistyped
	 * boot answer failed kernelpost and, through the implicit taint, the
	 * custody gate of every boot -- a tell is not a tamper).
	 */
	if (a->verdict == VERDICT_FAIL && e->failed > 0)
		E.failed_gates++;
}

/* The interactive members of the catalog: their run is itself evidence. */
void
evidence_note_action(const char *name)
{
	/*
	 * Only actions at which a SECRET is typed count: the prompted bit of
	 * the handover word means "a hidden line was read", not "a key was
	 * pressed" -- report_act's pause and reveal_act's words do not.
	 * unlock_act counts itself (evidence_note_prompted): it asks only
	 * when the TPM did not answer for the owner.
	 */
	static const char *const interactive[] = { "prompt", "sentinel",
	    "confirm", NULL };
	unsigned int i;

	for (i = 0; interactive[i] != NULL; i++)
		if (strcmp(interactive[i], name) == 0) {
			E.prompted++;
			return;
		}
}

void
evidence_note_prompted(void)
{
	E.prompted++;
}

void
evidence_note_attempt(void)
{
	E.attempts++;
}

void
evidence_note_prompt(uint64_t dwell_ms, uint64_t cadence_ms)
{
	E.prompt_ms += dwell_ms;
	if (cadence_ms > E.cadence_ms)
		E.cadence_ms = cadence_ms;
}

void
evidence_set_duress(void)
{
	E.duress = true;
}

void
evidence_set_taint(void)
{
	E.taint = true;
}

void
evidence_set_silence(void)
{
	E.silence = true;
}

void
evidence_set_unlocked(void)
{
	E.unlocked = true;
}

void
evidence_set_code(void)
{
	E.code = true;
}

uint8_t
evidence_flags(void)
{
	uint8_t f = 0;

	if (E.taint)
		f |= RECORD_F_TAINT;
	if (E.duress)
		f |= RECORD_F_DURESS;	/* the TPM's verdict (tpm_keyfile.c) */
	if (E.prompted > 0)
		f |= RECORD_F_PROMPTED;
	if (E.unlocked)
		f |= RECORD_F_UNLOCKED;
	if (E.rescue)
		f |= RECORD_F_RESCUE;
	if (E.code)
		f |= RECORD_F_CODE;
	return (f);
}

void
evidence_set_rescue(const char *root)
{
	E.rescue = true;
	strlcpy(E.rescue_root, root, sizeof(E.rescue_root));
}

void
evidence_set_rescue_keyfile(const char *file, const char *type)
{
	strlcpy(E.rescue_keyfile, file, sizeof(E.rescue_keyfile));
	strlcpy(E.rescue_keytype, type, sizeof(E.rescue_keytype));
}

/*
 * The canonical rendering: one line per gate "phase:gate:verdict:failed:
 * skipped", then the counters. Deterministic for a given boot, so two
 * derivations (the handover word, the reveal words) agree.
 */
void
evidence_digest(uint8_t out[static SHA256_DIGEST_LENGTH])
{
	SHA256_CTX ctx;
	char line[128];
	unsigned int i;

	SHA256_Init(&ctx);
	for (i = 0; i < E.ngates; i++) {
		snprintf(line, sizeof(line), "%u:%s:%u:%u:%u\n",
		    E.gates[i].phase, E.gates[i].gate, E.gates[i].verdict,
		    E.gates[i].failed, E.gates[i].skipped);
		SHA256_Update(&ctx, line, strlen(line));
	}
	snprintf(line, sizeof(line), "f=%u p=%u a=%u t=%u d=%u\n",
	    E.failed_gates, E.prompted, E.attempts, E.taint ? 1 : 0, E.duress ? 1 : 0);
	SHA256_Update(&ctx, line, strlen(line));
	SHA256_Final(out, &ctx);
}
