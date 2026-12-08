/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * code.c -- the code before the passphrase: the measure register, the
 * sealed object, the time code, the cap. See code.h.
 */

#include <stand.h>
#include <string.h>

#include <crypto/sha2/sha256.h>

#include "claim.h"
#include "gate.h"
#include "clock.h"
#include "code.h"
#include "evidence.h"
#include "record.h"		/* hmac_sha256, leaf_u32 */
#include "tpm.h"
#include "tpm_keyfile.h"	/* tpm_keyfile_storage_key */

#define	CODE_PCR_FIRST	8	/* 0..7 are the firmware's */
#define	CODE_PCR_LAST	15	/* 16 and 23 reset from locality 0, 17..22 are the DRTM's */

static const char code_cap_label[] = "elvboot code cap";

static struct code_state S = { .reason = "not tried" };
static uint8_t totp_secret[CODE_TOTP_LEN];
static uint8_t register_digest[SHA256_DIGEST_LENGTH];	/* the running digest, zeros at entry like a PCR */
static bool tried;

/*
 * One measurement into the running digest, the way a PCR is extended:
 * digest = sha256(digest || sha256(gate 0 claim 0 type present value)).
 */
static void
fold(const char *gate, const char *name, const struct measurement *m)
{
	SHA256_CTX ctx;
	uint8_t one[SHA256_DIGEST_LENGTH], head[2];

	head[0] = (uint8_t)m->type;
	head[1] = m->present ? 1 : 0;
	SHA256_Init(&ctx);
	SHA256_Update(&ctx, gate, strlen(gate) + 1);
	SHA256_Update(&ctx, name, strlen(name) + 1);
	SHA256_Update(&ctx, head, sizeof(head));
	if (m->present) {
		if (m->type == MEAS_BYTE)
			SHA256_Update(&ctx, &m->value.byte, 1);
		else
			SHA256_Update(&ctx, m->value.digest,
			    sizeof(m->value.digest));
	}
	SHA256_Final(one, &ctx);
	SHA256_Init(&ctx);
	SHA256_Update(&ctx, register_digest, sizeof(register_digest));
	SHA256_Update(&ctx, one, sizeof(one));
	SHA256_Final(register_digest, &ctx);
}

void
code_extend(const struct appraisal *a)
{
	const struct claim *c;
	const struct claim_result *r;

	if (tried) {
		printf("%s: extend: after the code, not measured into the register\n",
		    a->gate->name);
		return;
	}
	for (c = a->gate->claims, r = a->results; c->measure != NULL; c++, r++) {
		fold(a->gate->name, c->expected.name, &r->actual);
		S.measured++;
	}
}

void
code_totp(const uint8_t *secret, size_t len, uint64_t epoch,
    char out[static CODE_DIGITS + 1])
{
	uint8_t msg[8], mac[SHA256_DIGEST_LENGTH];
	uint64_t step = epoch / CODE_STEP_S;
	uint32_t bin, mod = 1;
	unsigned int i, off;

	for (i = 0; i < sizeof(msg); i++)
		msg[i] = (uint8_t)(step >> (8 * (sizeof(msg) - 1 - i)));
	hmac_sha256(secret, len, msg, sizeof(msg), mac);
	off = mac[sizeof(mac) - 1] & 0x0f;
	bin = ((uint32_t)(mac[off] & 0x7f) << 24) | ((uint32_t)mac[off + 1] << 16) |
	    ((uint32_t)mac[off + 2] << 8) | (uint32_t)mac[off + 3];
	for (i = 0; i < CODE_DIGITS; i++)
		mod *= 10;
	bin %= mod;
	for (i = 0; i < CODE_DIGITS; i++) {
		out[CODE_DIGITS - 1 - i] = (char)('0' + bin % 10);
		bin /= 10;
	}
	out[CODE_DIGITS] = '\0';
	explicit_bzero(mac, sizeof(mac));
}

static void
publish_bank(const uint8_t bank[static SHA256_DIGEST_LENGTH])
{
	static const char hx[] = "0123456789abcdef";
	char hex[2 * SHA256_DIGEST_LENGTH + 1];
	size_t i;

	if (evidence()->silence)
		return;
	for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		hex[2 * i] = hx[bank[i] >> 4];
		hex[2 * i + 1] = hx[bank[i] & 0x0f];
	}
	hex[2 * i] = '\0';
	setenv("loader.trust.tpm.code.bank", hex, 1);
}

/* The register carries this boot's measurements; one more extend ends its use. */
static void
cap(uint32_t pcr)
{
	SHA256_CTX ctx;
	uint8_t d[SHA256_DIGEST_LENGTH];

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, code_cap_label, sizeof(code_cap_label) - 1);
	SHA256_Final(d, &ctx);
	(void)tpm_pcr_extend(pcr, d);
}

static void
code_open(void)
{
	const char *h = getenv("loader.trust.tpm.code.handle");
	const char *pc = getenv("loader.trust.tpm.code.pcrs");
	const char *mp = getenv("loader.trust.tpm.measure.pcr");
	struct tpm_policy_step step = { .op = TPM_POLICY_PCR };
	uint8_t secret[CODE_SECRET_LEN], kd[SHA256_DIGEST_LENGTH];
	uint8_t bank[SHA256_DIGEST_LENGTH];
	uint32_t keyhandle, handle, pcr, cappcr;
	size_t len = 0;

	if (h == NULL && pc == NULL && mp == NULL) {
		S.reason = "not configured";
		return;
	}
	S.configured = true;
	if (h == NULL || pc == NULL || mp == NULL) {
		S.reason = "incomplete: tpm.code.handle, tpm.code.pcrs, tpm.measure.pcr";
		return;
	}
	if (!leaf_u32("loader.trust.tpm.measure.pcr", &pcr) ||
	    pcr < CODE_PCR_FIRST || pcr > CODE_PCR_LAST) {
		S.reason = "bad tpm.measure.pcr (8..15)";
		return;
	}
	if (leaf_u32("loader.trust.tpm.cap.pcr", &cappcr) && cappcr == pcr) {
		S.reason = "tpm.measure.pcr is the cap PCR";
		return;
	}
	/* From here on the register is touched: every way out caps it. */
	if (!tpm_pcr_extend(pcr, register_digest)) {
		S.reason = "the measure register did not extend";
		cap(pcr);
		return;
	}
	if (!leaf_u32("loader.trust.tpm.code.handle", &handle)) {
		S.reason = "bad tpm.code.handle";
		cap(pcr);
		return;
	}
	if (!tpm_parse_pcrs(pc, &step.mask) || (step.mask & (1u << pcr)) == 0) {
		S.reason = "bad tpm.code.pcrs (the list must name the measure register)";
		cap(pcr);
		return;
	}
	if (tpm_pcr_bank(step.mask, bank))
		publish_bank(bank);
	if (!tpm_keyfile_storage_key(&keyhandle, kd, &S.reason)) {
		cap(pcr);
		return;
	}
	if (!tpm_unseal(keyhandle, kd, handle, &step, 1, NULL, 0, secret,
	    sizeof(secret), &len)) {
		S.reason = tpm_last_error();
		explicit_bzero(secret, sizeof(secret));
		cap(pcr);
		return;
	}
	cap(pcr);
	if (len != sizeof(secret)) {
		S.reason = "the object is not the code's (length)";
		explicit_bzero(secret, sizeof(secret));
		return;
	}
	memcpy(totp_secret, secret, CODE_TOTP_LEN);
	memcpy(S.unlock, secret + CODE_TOTP_LEN, CODE_UNLOCK_LEN);
	explicit_bzero(secret, sizeof(secret));
	S.opened = true;
	S.reason = "ok";
}

const struct code_state *
code_state(void)
{
	if (!tried) {
		tried = true;
		code_open();
	}
	return (&S);
}

bool
code_digits(char now[static CODE_DIGITS + 1], char next[static CODE_DIGITS + 1],
    unsigned int *left_s)
{
	struct stamp s;

	if (!code_state()->opened)
		return (false);
	clock_now(&s);
	if (!clock_rtc_ok() || s.epoch == 0)
		return (false);
	code_totp(totp_secret, sizeof(totp_secret), s.epoch, now);
	code_totp(totp_secret, sizeof(totp_secret), s.epoch + CODE_STEP_S, next);
	*left_s = CODE_STEP_S - (unsigned int)(s.epoch % CODE_STEP_S);
	return (true);
}

void
code_wipe(void)
{
	explicit_bzero(totp_secret, sizeof(totp_secret));
	explicit_bzero(S.unlock, sizeof(S.unlock));
	if (S.opened) {
		S.opened = false;
		S.reason = "wiped";
	}
}
