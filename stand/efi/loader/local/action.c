/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * action.c -- the const catalog of actions, shared across layers.
 *
 * Every action is UNCONDITIONAL: it always does its thing when run. WHETHER it
 * runs is the policy's decision, via a firing predicate (policy.h). So no
 * handler here inspects the verdict to decide whether to act -- report always
 * warns, halt always halts, publish always exposes. The policy binds report to
 * when_fail, publish to when_always, and so on.
 *
 * publish is where the results reach kenv (loader.trust.<gate>.*); every other
 * action reads what it needs from the appraisal directly, not from kenv.
 * Interactive actions leave their facts in the ledger (evidence.h): attempts,
 * dwell, cadence. The passphrase of the disk is the TPM's to judge
 * (tpm_keyfile.h); the one hash an action compares, unlock_act's, opens
 * nothing. Under silence (silence_act) nothing is
 * published to the console or kenv any more -- the handover word remains
 * the only channel, and it is opaque.
 */

#include <stand.h>
#include <string.h>
#include <bootstrap.h>

#include <efi.h>
#include <efilib.h>			/* RS (reset), delay */

#include <crypto/sha2/sha256.h>
#include <geom/eli/pkcs5v2.h>		/* the unlock passphrase, stretched */

#include "measurement.h"
#include "claim.h"
#include "gate.h"
#include "action.h"
#include "tpm_keyfile.h"		/* tpm_keyfile_wipe */
#include "geli_keys.h"		/* geli_keys_wipe */
#include "policy.h"
#include "evidence.h"
#include "clock.h"
#include "record.h"
#include "code.h"
#include "nvme.h"

#define	LISTLEN	192

void	delay(int usecs);		/* libefi/delay.c, undeclared upstream */

/* ------------------------------------------------------------- helpers */

void
halt_boot(const char *why)
{
	printf("*** boot %s ***\n", why);
	/*
	 * Nothing proceeds from here, so nothing may stay readable: the key
	 * files the TPM released and the GELI keys the dialog derived are
	 * wiped, and the machine powers off -- a halted machine under power
	 * keeps its RAM for whoever opens it. Ten seconds for the line above.
	 */
	tpm_keyfile_wipe();
	geli_keys_wipe();
	code_wipe();
	printf("powering off in ten seconds\n");
	delay(10 * 1000000);
	RS->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, NULL);
	for (;;)
		(void)getchar();
}

/*
 * Read a line without echoing -- getchar does not echo (ngets would). The
 * dwell (first key to Enter) and the longest pause between two keys go to
 * the ledger: both are duress tells the coercer cannot forbid.
 */
void
readsecret(char *buf, size_t sz)
{
	struct stamp t0, tk, tprev;
	uint64_t cadence = 0, gap;
	size_t n = 0;
	int c;
	bool first = true;

	/* Nothing typed before the prompt is the secret. */
	while (ischar())
		(void)getchar();
	clock_now(&t0);
	tprev = t0;
	while ((c = getchar()) != '\r' && c != '\n' && c != -1) {
		clock_now(&tk);
		if (!first) {
			gap = clock_ms_between(&tprev, &tk);
			if (gap > cadence)
				cadence = gap;
		}
		first = false;
		tprev = tk;
		if (c == '\b' || c == 0x7f) {	/* backspace edits the line */
			if (n > 0)
				buf[--n] = '\0';
			continue;
		}
		if (n + 1 < sz)
			buf[n++] = c;
	}
	buf[n] = '\0';
	clock_now(&tk);
	evidence_note_prompt(clock_ms_between(&t0, &tk), cadence);
	evidence_note_attempt();
}

/*
 * The same line once more, to confirm: no evidence -- the ledger counts
 * secrets typed, not lines -- and no typeahead either.
 */
void
readsecret_confirm(char *buf, size_t sz)
{
	size_t n = 0;
	int c;

	while (ischar())
		(void)getchar();
	while ((c = getchar()) != '\r' && c != '\n' && c != -1) {
		if (c == '\b' || c == 0x7f) {
			if (n > 0)
				buf[--n] = '\0';
			continue;
		}
		if (n + 1 < sz)
			buf[n++] = c;
	}
	buf[n] = '\0';
}

/* Lower-case hex of SHA256(buf); out holds 2*LEN + 1. */
static void
sha256_hex(const void *buf, size_t len, char *out)
{
	static const char hex[] = "0123456789abcdef";
	uint8_t d[SHA256_DIGEST_LENGTH];
	SHA256_CTX ctx;
	int i;

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, buf, len);
	SHA256_Final(d, &ctx);
	for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		out[2 * i] = hex[d[i] >> 4];
		out[2 * i + 1] = hex[d[i] & 0x0f];
	}
	out[2 * SHA256_DIGEST_LENGTH] = '\0';
}

static void
hex_of(const uint8_t *d, size_t len, char *out)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[2 * i] = hex[d[i] >> 4];
		out[2 * i + 1] = hex[d[i] & 0x0f];
	}
	out[2 * len] = '\0';
}

/* Read a gate config leaf, "loader.trust.<gate>.<leaf>". */
static const char *
kenv(const struct appraisal *a, const char *leaf)
{
	char name[64];

	gate_var(a->gate, leaf, name, sizeof(name));
	return (getenv(name));
}

/* Set loader.trust.<gate>.<leaf> = value -- unless the boot is silenced. */
static void
publish(const struct gate *g, const char *leaf, const char *value)
{
	char name[64];

	if (evidence()->silence)
		return;
	gate_var(g, leaf, name, sizeof(name));
	setenv(name, value, 1);
}

/* The handover channel: set even under silence (opaque by construction). */
static void
publish_always(const struct gate *g, const char *leaf, const char *value)
{
	char name[64];

	gate_var(g, leaf, name, sizeof(name));
	setenv(name, value, 1);
}

static void
record(char *list, const char *name, size_t sz)
{
	if (list[0] != '\0')
		(void)strlcat(list, ",", sz);
	(void)strlcat(list, name, sz);
}

/* Comma list of the claim names whose result carries this verdict. */
static void
list_by_verdict(const struct appraisal *a, enum verdict want, char *buf, size_t sz)
{
	const struct claim *c;
	const struct claim_result *r;

	buf[0] = '\0';
	for (c = a->gate->claims, r = a->results; c->measure != NULL; c++, r++)
		if (r->verdict == want)
			record(buf, c->expected.name, sz);
}

/* --- baseline --- */

static void
action_proceed(const struct appraisal *a __unused)
{
	/* Continue execution; at loaderlock this lets the boot proceed. */
}

/* --- exposure --- */

/* Write the appraisal to kenv: each value, each diagnostic, the three lists. */
static void
action_publish(const struct appraisal *a)
{
	char list[LISTLEN], val[2 * SHA256_DIGEST_LENGTH + 1];
	const struct claim *c;
	const struct claim_result *r;

	for (c = a->gate->claims, r = a->results; c->measure != NULL; c++, r++) {
		if (r->actual.present && c->publish != NULL) {
			measurement_render(&r->actual, val, sizeof(val));
			publish(a->gate, c->publish, val);
		}
		if (r->diag.leaf != NULL)
			publish(a->gate, r->diag.leaf, r->diag.text);
	}
	list_by_verdict(a, VERDICT_PASS, list, sizeof(list));
	publish(a->gate, "passed", list);
	list_by_verdict(a, VERDICT_FAIL, list, sizeof(list));
	publish(a->gate, "failed", list);
	list_by_verdict(a, VERDICT_SKIP, list, sizeof(list));
	publish(a->gate, "skipped", list);
}

static void
action_silence(const struct appraisal *a __unused)
{
	evidence_set_silence();
}

/* --- evidence --- */

static void
action_report(const struct appraisal *a)
{
	char failed[LISTLEN], passed[LISTLEN];
	int c;

	list_by_verdict(a, VERDICT_FAIL, failed, sizeof(failed));
	list_by_verdict(a, VERDICT_PASS, passed, sizeof(passed));
	printf("\n*** platform trust: failed=[%s] passed=[%s] ***\n",
	    failed, passed);
	/*
	 * A key already in the buffer -- the Enter that chose this medium
	 * in the firmware's boot menu -- would end the pause before it is
	 * read, and the key then pressed for it would go to the next prompt
	 * ("as if the key were handed on to GELI").
	 */
	while (ischar())
		(void)getchar();
	/*
	 * The report is the last word the owner gets before the dialog; x
	 * lets them act on it: power off, with the halt counter raised first
	 * so the next boot reports HaltQuiet -- a halt at the report is a
	 * halt like any other, it must leave its trace.
	 */
	printf("Press any key to continue, x to power off.\n");
	c = getchar();
	if (c == 'x' || c == 'X') {
		printf("powering off; the halt counter is raised, the next boot says so\n");
		(void)halt_count_raise();
		RS->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, NULL);
		halt_boot("poweroff failed");
	}
}

static void
action_message(const struct appraisal *a)
{
	const char *msg = kenv(a, "message");

	printf("%s\n", msg != NULL ? msg : "platform trust check failed");
}

/*
 * The context line the owner recognises. The human is the one measurement
 * instrument the platform cannot enumerate: they often know what SHOULD
 * have been (the boot number, when the machine last ran, whether it was
 * switched on without them). loader.trust.<gate>.display names the items,
 * space-separated and shown in that order: bootcount (this boot's number),
 * lastboot (RTC of the previous boot), cycles and unclean (NVMe power
 * cycles and unsafe shutdowns since the previous record; an honest boot
 * shows +1 and +0), gates (appraisals so far, ok/failed), attempts (hidden
 * lines typed this boot). Not interactive: the judgement flows into what
 * the owner does after the kernel starts. Without a valid record the line
 * SAYS which (none, or present but not verified) and shows ? for the record
 * items -- an absence is a fact worth reading too, not a blank. The coercer
 * reads the line as well: only items
 * whose knowledge helps no attacker belong here, and the selection is the
 * owner's conf decision.
 */
static bool
display_item_is(const char *p, size_t n, const char *name)
{
	return (strlen(name) == n && strncmp(p, name, n) == 0);
}

static void
display_line(const struct appraisal *a, const char *items)
{
	const char *p;
	const struct record_state *rs = record_state();
	const struct evidence *e = evidence();
	struct nvme_smart ns;
	struct stamp s;
	char iso[32];
	size_t n;
	bool nvme, first = true;

	nvme = rs->valid && nvme_smart(&ns);
	printf("%s:", a->gate->name);
	if (!rs->valid)
		printf(rs->present ?
		    " record present but it did not verify --" :
		    " no record (first boot of this chain) --");
	for (p = items; *p != '\0'; p += n) {
		while (*p == ' ')
			p++;
		if (*p == '\0')
			break;
		for (n = 0; p[n] != '\0' && p[n] != ' '; n++)
			;
		printf(first ? " " : ", ");
		first = false;
		if (display_item_is(p, n, "bootcount")) {
			if (rs->valid)
				printf("boot %llu",
				    (unsigned long long)rs->prev.counter + 1);
			else
				printf("boot ?");
		} else if (display_item_is(p, n, "lastboot")) {
			if (rs->valid) {
				s.epoch = rs->prev.boot_epoch;
				s.nsec = 0;
				s.tsc = 0;
				clock_calendar(&s, NULL, NULL, iso, sizeof(iso));
				printf("last %s", iso);
			} else
				printf("last ?");
		} else if (display_item_is(p, n, "cycles")) {
			if (nvme)
				printf("cycles %+lld", (long long)
				    (ns.power_cycles - rs->prev.nvme_cycles));
			else
				printf("cycles ?");
		} else if (display_item_is(p, n, "unclean")) {
			if (nvme)
				printf("unclean %+lld", (long long)
				    (ns.unsafe_shutdowns - rs->prev.nvme_unsafe));
			else
				printf("unclean ?");
		} else if (display_item_is(p, n, "gates")) {
			printf("gates %u ok %u failed",
			    e->ngates - e->failed_gates, e->failed_gates);
		} else if (display_item_is(p, n, "attempts")) {
			printf("attempts %u", e->attempts);
		} else
			printf("?%.*s", (int)n, p);
	}
	printf("\n");
}

static void
action_display(const struct appraisal *a)
{
	const char *items = kenv(a, "display");

	if (items == NULL || items[0] == '\0') {
		printf("%s: display: no items configured\n", a->gate->name);
		return;
	}
	display_line(a, items);
}

/* Pose a plaintext question, read the answer, record it (not verified). */
static void
action_prompt(const struct appraisal *a)
{
	const char *q = kenv(a, "question");
	char ans[128], name[64];

	if (q == NULL)
		return;
	printf("%s ", q);
	ngets(ans, sizeof(ans));
	gate_var(a->gate, "answer", name, sizeof(name));
	setenv(name, ans, 1);
}

/*
 * The sentinel: an innocent question whose answer selects the reaction --
 * but the classification lives in earlboot, behind the encrypted root.
 * Here only the salted hash of the answer and of its first character are
 * published (loader.trust.<gate>.answer / .answer.first); no reaction, no
 * visible difference for any input, including none. The context line the
 * owner sees first is display_act's: loader.trust.<gate>.display names the
 * items, and the line stays on screen while the question waits.
 */
static void
action_sentinel(const struct appraisal *a)
{
	const char *q = kenv(a, "question"), *kv = kenv(a, "salt");
	const char *show = kenv(a, "display");
	char ans[128], buf[256], hash[2 * SHA256_DIGEST_LENGTH + 1];
	char salt[128];

	/* Own copy: a getenv() pointer is dead after the setenv() of publish. */
	strlcpy(salt, kv != NULL ? kv : "", sizeof(salt));

	if (q == NULL)
		return;
	if (show != NULL)
		display_line(a, show);
	printf("%s ", q);
	readsecret(ans, sizeof(ans));
	printf("\n");
	snprintf(buf, sizeof(buf), "%s%s", salt, ans);
	sha256_hex(buf, strlen(buf), hash);
	publish_always(a->gate, "answer", hash);
	snprintf(buf, sizeof(buf), "%s%c", salt, ans[0]);
	sha256_hex(buf, strlen(buf), hash);
	publish_always(a->gate, "answer.first", hash);
	explicit_bzero(ans, sizeof(ans));
	explicit_bzero(buf, sizeof(buf));
}

/*
 * Append the appraisal to the medium (/EFI/elvboot/record) and keep the
 * last one in NVRAM (ElvAppraisal): the forensic trace outlives a reboot
 * and a wiped root. Plain text, MAC-sealed by the next boot's chain link.
 */
static void
action_record(const struct appraisal *a)
{
	char failed[LISTLEN], passed[LISTLEN], line[512], iso[32];
	const struct record_state *rs = record_state();
	struct stamp now;

	list_by_verdict(a, VERDICT_FAIL, failed, sizeof(failed));
	list_by_verdict(a, VERDICT_PASS, passed, sizeof(passed));
	clock_now(&now);
	clock_calendar(&now, NULL, NULL, iso, sizeof(iso));
	snprintf(line, sizeof(line), "%s boot=%llu gate=%s verdict=%s "
	    "failed=[%s] passed=[%s]\n", iso,
	    (unsigned long long)(rs->valid ? rs->prev.counter + 1 : 0),
	    a->gate->name, a->verdict == VERDICT_PASS ? "pass" : "fail",
	    failed, passed);
	(void)record_medium_append("record", line, strlen(line));
	(void)record_var_set("ElvAppraisal", line, strlen(line));
}

/* --- response --- */

static void
action_confirm(const struct appraisal *a)
{
	int c;

	printf("%s: tamper detected -- continue? (y/N) ", a->gate->name);
	c = getchar();
	printf("\n");
	if (c != 'y' && c != 'Y')
		halt_boot("aborted");
}

/*
 * The informed decision: a gate fell, the owner says "I know, go on".
 * Reports which claims failed, then asks for the one passphrase the
 * loader still holds a hash of (LOADER_TRUST_UNLOCK_SECRET, site.mk:
 * PBKDF2 under the record salt, unlock_owner): three tries, then the
 * boot halts. The hash opens nothing and tells no second role apart --
 * that is why it may live in the binary.
 * Without a hash compiled in the action reports and continues,
 * so an unprovisioned build cannot brick. Bind it where a deviation is
 * worth a decision: the chain on the medium after a boot from the
 * reserve card, a moved inventory set.
 */
/*
 * The owner's acknowledgement, the one dialog both unlock_act and
 * offer_act hold: three tries at the passphrase whose hash the loader
 * carries (LOADER_TRUST_UNLOCK_SECRET), then the boot halts. true when
 * the owner answered; false only when no hash is compiled in -- the
 * caller decides what an unprovisioned build does with that.
 */
/*
 * The unlock passphrase is compared as PBKDF2-HMAC-SHA512 (pkcs5v2 is
 * GELI's, SHA512) over the first eight bytes of the record salt,
 * UNLOCK_ITERATIONS rounds, 32 bytes, in hex (what elebake stage baseline
 * prompt derives with openssl enc -pbkdf2 -md sha512): a card
 * thief with the binary faces the rounds, not a bare SHA256. Without the
 * salt there is no unlock hash to compare.
 */
#define	UNLOCK_ITERATIONS	100000
#define	UNLOCK_SALT_LEN		8

/*
 * The unlock value is what PBKDF2 makes of the unlock passphrase; the
 * binary carries its hex. It reaches this comparison from two sources:
 * typed (unlock_owner) or out of the TPM's sealed object (code.h).
 */
static bool
unlock_value_matches(const uint8_t key[static SHA256_DIGEST_LENGTH])
{
#if !defined(LOADER_TRUST_UNLOCK_SECRET) || !defined(LOADER_TRUST_RECORD_SALT)
	(void)key;
	return (false);
#else
	char hash[2 * SHA256_DIGEST_LENGTH + 1];
	bool ok;

	hex_of(key, SHA256_DIGEST_LENGTH, hash);
	ok = strlen(hash) == strlen(LOADER_TRUST_UNLOCK_SECRET) &&
	    ct_equal(hash, LOADER_TRUST_UNLOCK_SECRET, strlen(hash));
	explicit_bzero(hash, sizeof(hash));
	return (ok);
#endif
}

static bool
unlock_owner(const struct appraisal *a)
{
#if !defined(LOADER_TRUST_UNLOCK_SECRET) || !defined(LOADER_TRUST_RECORD_SALT)
	return (false);
#else
	static const char salt[] = LOADER_TRUST_RECORD_SALT;
	char got[128];
	uint8_t key[SHA256_DIGEST_LENGTH];
	bool ok;
	int tries;

	if (strlen(salt) < UNLOCK_SALT_LEN)
		return (false);
	for (tries = 0; tries < 3; tries++) {
		printf("%s: unlock passphrase: ", a->gate->name);
		readsecret(got, sizeof(got));
		printf("\n");
		pkcs5v2_genkey_raw(key, sizeof(key), (const uint8_t *)salt, UNLOCK_SALT_LEN,
		    (const uint8_t *)got, strlen(got), UNLOCK_ITERATIONS);
		explicit_bzero(got, sizeof(got));
		ok = unlock_value_matches(key);
		explicit_bzero(key, sizeof(key));
		if (ok) {
			evidence_set_unlocked();	/* the word tells earlboot */
			return (true);
		}
		printf("wrong.\n");
	}
	halt_boot("locked");
	return (false);	/* not reached */
#endif
}

/*
 * LedgerFailed says only that a gate before this one fell; the owner at
 * the prompt decides about the cause. Every earlier gate's failed list as
 * published (loader.trust.<gate>.failed, non-empty) follows the headline.
 */
static void
ledger_failed_show(const struct appraisal *a)
{
	struct env_var *ev;
	const char *n;
	size_t l;
	char gate[64];

	for (ev = environ; ev != NULL; ev = ev->ev_next) {
		n = ev->ev_name;
		if (strncmp(n, "loader.trust.", 13) != 0)
			continue;
		l = strlen(n);
		if (l < 21 || strcmp(n + l - 7, ".failed") != 0)
			continue;
		if (ev->ev_value == NULL || ((const char *)ev->ev_value)[0] == '\0')
			continue;
		l = l - 13 - 7;
		if (l >= sizeof(gate))
			continue;
		memcpy(gate, n + 13, l);
		gate[l] = '\0';
		if (strcmp(gate, a->gate->name) == 0)
			continue;
		printf("    %s: %s\n", gate, (const char *)ev->ev_value);
	}
}

/*
 * Two sources for the one unlock value. With the code configured
 * (code.h) the TPM answers first: it released its object only because
 * this boot's measurements are the sealed boot's, and the value in it
 * meets the hash -- the quiet boot, nothing is asked, the ledger says
 * "code". Otherwise the owner answers by hand as ever, and the ledger
 * says "unlocked". Bound to when_always the TPM decides between quiet
 * and loud; bound to when_fail without the code leaves it is the dialog
 * of a fallen gate.
 */
static void
action_unlock(const struct appraisal *a)
{
	const struct code_state *cs = code_state();
	char failed[LISTLEN];

	if (cs->opened && unlock_value_matches(cs->unlock)) {
		code_wipe();
		evidence_set_code();
		return;
	}
	code_wipe();
	evidence_note_prompted();
	list_by_verdict(a, VERDICT_FAIL, failed, sizeof(failed));
	if (cs->configured)
		printf("\n*** %s: the TPM did not answer for this boot (%s) ***\n",
		    a->gate->name, cs->reason);
	if (!cs->configured || failed[0] != '\0')
		printf("\n*** %s: verification failed [%s] ***\n", a->gate->name, failed);
	if (cs->configured || strstr(failed, "LedgerFailed") != NULL)
		ledger_failed_show(a);
	if (!unlock_owner(a))
		printf("no unlock secret compiled in -- continuing.\n");
}

/*
 * The measure register and the code before the passphrase (code.h).
 * extend_act folds its gate's measurements; code_act lets the TPM judge
 * and shows the owner what it released: the digits of this half minute
 * and of the next, to compare with the second device BEFORE anything is
 * typed. "no code" names the reason and every gate that published a
 * failed list -- the loader's own comparison, here only as explanation.
 */
static void
action_extend(const struct appraisal *a)
{
	code_extend(a);
}

static void
action_code(const struct appraisal *a)
{
	const struct code_state *cs = code_state();
	char now[CODE_DIGITS + 1], next[CODE_DIGITS + 1], failed[LISTLEN];
	unsigned int left;

	if (evidence()->silence)
		return;
	if (code_digits(now, next, &left)) {
		printf("\n%s: code %.3s %s  (%us, then %.3s %s)\n", a->gate->name,
		    now, now + 3, left, next, next + 3);
		explicit_bzero(now, sizeof(now));
		explicit_bzero(next, sizeof(next));
		return;
	}
	printf("\n*** %s: no code (%s) ***\n", a->gate->name,
	    cs->opened ? "no RTC" : cs->reason);
	list_by_verdict(a, VERDICT_FAIL, failed, sizeof(failed));
	if (failed[0] != '\0')
		printf("    %s: %s\n", a->gate->name, failed);
	ledger_failed_show(a);
}

#define	OFFER_WAIT_S	3

/*
 * The deliberate way into the rescue root, at the owner's hand and before
 * GELI: one question with a timeout -- Enter, any other key or the timeout
 * keep the silent boot silent, an unattended cold start never stops here --
 * then the owner's acknowledgement (unlock_owner: leaving the silent boot
 * is acknowledged like every other deviation, the passphrase proves the
 * owner of the machine, not the holder of the card), then the divert:
 * vfs.root.mountfrom from loader.trust.<gate>.rescue (a fixed target, no
 * free text and no variable from the running system, so the measured kernel
 * boots nothing but the rescue root) -- set at the END of the kernel phase
 * like the decoy's (policy.c, rescue_divert): the Lua side sets
 * vfs.root.mountfrom from loader.conf after this phase and would undo it
 * here, and the kenv guard measures the production value; the TPM not asked (geli_open.c: the
 * typed passphrase goes to the providers alone -- the rescue partition
 * opens with it and the preloaded key file -- the owner's seal and the
 * counters stay untouched, as on the duress path), the record flagged
 * RESCUE so the next boot sees that a rescue boot lay between. Without an
 * unlock hash compiled in the offer is withdrawn: a deviation needs the
 * acknowledgement, an unprovisioned build stays on its production root.
 *
 * The card's GELI key file travels only on the way to the rescue root
 * (loader.trust.<gate>.rescue.provider names the partition, .keyfile the
 * file; preloaded as <provider>:geli_keyfile0 like 'load -t'): the
 * production loader.conf names no key file for the card, so on the
 * production path the kernel never tries the card -- and never asks for
 * it. This phase can only NOTE the file (file_loadraw refuses before a
 * kernel is loaded); the kernel phase loads it before its policies and
 * the dialog (policy.c, rescue_keyfile_load). The leafs are in the
 * environment because the loader read loader.trust.conf before this
 * phase (policy.c, trust_conf_preload).
 */
static void
action_offer(const struct appraisal *a)
{
	const char *root = kenv(a, "rescue");
	const char *prov, *keyfile;
	char note[128], provider[32], file[128], type[64];
	int c = -1, waited;

	if (root == NULL || root[0] == '\0')
		return;
	/* Own copies: a getenv() pointer is dead after setenv()/unsetenv(). */
	strlcpy(note, root, sizeof(note));
	provider[0] = file[0] = '\0';
	prov = kenv(a, "rescue.provider");
	if (prov != NULL)
		strlcpy(provider, prov, sizeof(provider));
	keyfile = kenv(a, "rescue.keyfile");
	if (keyfile != NULL)
		strlcpy(file, keyfile, sizeof(file));
	while (ischar())		/* a key from the firmware's boot menu is no answer */
		(void)getchar();
	printf("%s: boot the rescue root %s? (y/N) [%d s] ", a->gate->name, note, OFFER_WAIT_S);
	for (waited = 0; waited < OFFER_WAIT_S * 10 && !ischar(); waited++)
		delay(100000);
	if (ischar())
		c = getchar();
	printf("\n");
	if (c != 'y' && c != 'Y')
		return;
	if (!unlock_owner(a)) {
		printf("%s: no unlock secret compiled in -- the rescue root needs the owner's acknowledgement, staying on the production root\n",
		    a->gate->name);
		return;
	}
	if (provider[0] != '\0' && file[0] != '\0') {
		snprintf(type, sizeof(type), "%s:geli_keyfile0", provider);
		evidence_set_rescue_keyfile(file, type);
	}
	evidence_set_rescue(note);
	printf("%s: rescue boot acknowledged -- %s at the kernel phase, the TPM is not asked\n",
	    a->gate->name, note);
}

/* Sleep 2^attempts seconds (capped at 64) before whatever comes next. */
static void
action_tarpit(const struct appraisal *a __unused)
{
	unsigned int n = evidence()->attempts, s = 1;

	while (n-- > 0 && s < 64)
		s *= 2;
	delay((int)s * 1000000);
}

/*
 * Four words the owner can recognise, derived from the record secret and
 * the ledger: an honest loader with the owner's secret shows the words on
 * the owner's card. Proves the binary, not the medium (see action.h).
 */
static const char *const reveal_words[] = {
	"acre","aged","ahoy","aims","airy","ajar","alps","amid","ants","apex",
	"arch","army","atom","aunt","auto","avid","axis","back","bake","balm",
	"band","bark","barn","bass","bath","bead","beam","bean","bear","beat",
	"bell","belt","bend","bike","bird","blue","boat","bold","bolt","bond",
	"bone","book","boot","born","bowl","brew","bulb","bulk","bump","bush",
	"cafe","cage","cake","calm","camp","cane","cape","card","cart","cash",
	"cast","cave","chef","chin","chip","city","clam","clay","clip","club",
	"coal","coat","code","coin","cold","colt","comb","cone","cook","cool",
	"cord","cork","corn","cost","crab","crew","crop","crow","cube","cure",
	"dart","dawn","deal","deck","deer","dent","desk","dial","dice","dime",
	"dine","dish","dock","dome","door","dose","dove","draw","drum","duck",
	"dune","dusk","dust","earl","east","echo","edge","envy","exam","face",
	"fact","fair","fall","fame","farm","fast","fawn","fern","film","fire",
	"fish","flag","flat","flax","fold","folk","font","food","fork","fort",
	"foxy","frog","fuel","fume","gain","game","gate","gear","germ","gift",
	"glow","glue","goat","gold","golf","gown","grid","grip","gulf","gust",
	"hail","hair","half","hall","hand","harp","hawk","heat","helm","herb",
	"hero","hill","hint","hive","hoof","hook","horn","hose","hour","hull",
	"idea","inch","iris","iron","isle","jade","jazz","jeep","jury","kelp",
	"kilt","kite","knob","lamb","lamp","lane","lark","lava","lawn","leaf",
	"lens","lily","lime","lion","loaf","lock","loft","luck","lung","mail",
	"malt","mane","maze","meal","mesa","milk","mint","mist","moat","mole",
	"moon","moss","moth","mule","nail","nest","newt","node","nose","note",
	"oats","opal","oven","palm","park","path","peak","pear","pier","pine",
	"pint","plum","pond","pump","quay","rain","ramp","reef","rice","ring",
	"road","robe","rock","root","rope","ruby","sail","salt","sand"
};

static void
action_reveal(const struct appraisal *a)
{
	uint8_t d[SHA256_DIGEST_LENGTH], w[SHA256_DIGEST_LENGTH];
	char hex[2 * SHA256_DIGEST_LENGTH + 1];
	unsigned int i;

	if (!word_secret_present()) {
		printf("%s: no word secret compiled in\n", a->gate->name);
		return;
	}
	evidence_digest(d);
	hex_of(d, sizeof(d), hex);
	word_hmac("reveal", hex, strlen(hex), w);
	printf("%s:", a->gate->name);
	for (i = 0; i < 4; i++)
		printf(" %s", reveal_words[w[i] %
		    (sizeof(reveal_words) / sizeof(reveal_words[0]))]);
	printf("\n");
}

static void
action_taint(const struct appraisal *a __unused)
{
	evidence_set_taint();
}

/* Halt when the RTC is past loader.trust.<gate>.deadline (epoch seconds). */
static void
action_expire(const struct appraisal *a)
{
	const char *dl = kenv(a, "deadline");
	struct stamp now;
	uint64_t deadline;

	if (dl == NULL)
		return;
	deadline = strtoull(dl, NULL, 10);
	clock_now(&now);
	if (now.epoch == 0 || deadline == 0)
		return;
	if (now.epoch > deadline)
		halt_boot("expired -- re-provision with elebake");
}

static void
action_single(const struct appraisal *a __unused)
{
	setenv("boot_single", "YES", 1);
}

/*
 * The handover word: HMAC(HMAC(word secret, "handover"),
 * "<ledger hex>|<counter>|<flags>"). earlboot recomputes it from the
 * same inputs it can see (the published ledger and counter) plus the flags
 * it CANNOT see -- so it learns the flags by trying all sixty-four: bit 1
 * taint, bit 2 duress, bit 4 prompted, bit 8 unlocked, bit 16 rescue, bit 32
 * code. Nothing else is derivable from the word. The
 * message is ASCII so a shell reproduces it byte for byte with openssl.
 */
static void
action_handover(const struct appraisal *a)
{
	const struct record_state *rs = record_state();
	uint8_t d[SHA256_DIGEST_LENGTH], w[SHA256_DIGEST_LENGTH];
	uint64_t counter = rs->valid ? rs->prev.counter + 1 : 1;
	unsigned int flags = evidence_flags();
	char hex[2 * SHA256_DIGEST_LENGTH + 1], msg[128];

	if (!word_secret_present())
		return;
	evidence_digest(d);
	hex_of(d, sizeof(d), hex);
	snprintf(msg, sizeof(msg), "%s|%llu|%u", hex,
	    (unsigned long long)counter, flags);
	word_hmac("handover", msg, strlen(msg), w);
	publish_always(a->gate, "ledger", hex);
	hex_of(w, sizeof(w), hex);
	publish_always(a->gate, "word", hex);
	snprintf(hex, sizeof(hex), "%llu", (unsigned long long)counter);
	publish_always(a->gate, "counter", hex);
}

static void
action_halt(const struct appraisal *a __unused)
{
	halt_boot("halted");
}

static void
action_panic(const struct appraisal *a)
{
	panic("%s: platform trust FAILED", a->gate->name);
}

static void
action_reboot(const struct appraisal *a __unused)
{
	RS->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
	halt_boot("reboot failed");	/* not reached if reset works */
}

static void
action_poweroff(const struct appraisal *a __unused)
{
	RS->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, NULL);
	halt_boot("poweroff failed");
}

ACTION_DEFINE(proceed,  action_proceed);
ACTION_DEFINE(publish,  action_publish);
ACTION_DEFINE(silence,  action_silence);
ACTION_DEFINE(report,   action_report);
ACTION_DEFINE(message,  action_message);
ACTION_DEFINE(display,  action_display);
ACTION_DEFINE(prompt,   action_prompt);
ACTION_DEFINE(sentinel, action_sentinel);
ACTION_DEFINE(record,   action_record);
ACTION_DEFINE(confirm,  action_confirm);
ACTION_DEFINE(unlock,   action_unlock);
ACTION_DEFINE(extend,   action_extend);
ACTION_DEFINE(code,     action_code);
ACTION_DEFINE(tarpit,   action_tarpit);
ACTION_DEFINE(reveal,   action_reveal);
ACTION_DEFINE(taint,    action_taint);
ACTION_DEFINE(expire,   action_expire);
ACTION_DEFINE(single,   action_single);
ACTION_DEFINE(offer,    action_offer);
ACTION_DEFINE(handover, action_handover);
ACTION_DEFINE(halt,     action_halt);
ACTION_DEFINE(panic,    action_panic);
ACTION_DEFINE(reboot,   action_reboot);
ACTION_DEFINE(poweroff, action_poweroff);
