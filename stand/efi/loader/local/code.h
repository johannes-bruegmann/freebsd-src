/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * code.h -- the code before the passphrase (code.c): the loader measures,
 * the TPM judges.
 *
 * Every gate compares its measurements with the owner's expectations, and
 * the comparison is the loader's own: a loader that is not the owner's
 * says "all passed" and asks for the passphrase. What such a loader cannot
 * do is make the TPM release an object that is sealed to the firmware's
 * measurement of the loader itself (PCR 4, extended before the first
 * instruction of the loader ran) and to a register the owner's loader
 * extends with what it measured.
 *
 * The measure register: extend_act folds every measurement of its gate --
 * gate, name, type, presence and value, never the verdict -- into a running
 * digest (code_extend). When the object is opened, that digest is extended
 * once into the PCR loader.trust.tpm.measure.pcr. A boot whose every
 * measurement equals the last sealed boot's leaves the same value there;
 * one that differs in a single byte does not.
 *
 * The object (loader.trust.tpm.code.handle) is sealed under PolicyPCR over
 * loader.trust.tpm.code.pcrs, which must name the measure register (the
 * owner's list: 0,2,4,7 and the register). No auth value: nothing is typed
 * for it, so it opens before the dialog of the boot. It holds CODE_SECRET_LEN
 * bytes: the secret of a time code (RFC 6238 over HMAC-SHA256, six digits,
 * steps of 30 s from the RTC read as UTC), then the unlock value -- what
 * PBKDF2 makes of the unlock passphrase, so unlock_act finds its hash met
 * without a prompt on a quiet boot (action.c).
 *
 * code_act prints the six digits; the owner's second device holds the same
 * secret and shows the same digits. The secret itself is never shown: a
 * visitor who switches the machine on reads digits that are worthless half
 * a minute later. "no code" with the reason when the TPM released nothing.
 *
 * The cap: after the one attempt the register is extended once more with a
 * fixed digest, opened or not, so nothing after the loader -- root in the
 * running system least of all -- satisfies the policy again in this boot.
 *
 * Before the object is tried, the digest PolicyPCR will be held against is
 * published as loader.trust.tpm.code.bank (sha256 over the selected PCRs,
 * the measure register extended, the cap not yet): elebake seals the next
 * object against the bank of a boot the owner accepted (stage tpm seal
 * <stage> code), so a rebuilt loader shows its code from the second boot on.
 *
 * Detection, not enforcement: the disk does not depend on this object. No
 * leaf: not configured, nothing is tried, nothing is extended. A leaf that
 * does not parse, a storage key that is not the baseline's, a TPM that
 * refuses: no code, and the reason says why.
 *
 * Limits. The firmware below PCR 4 has to be honest. Whoever starts the
 * owner's loader with the RTC set ahead reads the digits of that minute:
 * one boot per step of 30 s, each of them counted by the anchors.
 *
 * Not a catalog: internal to the local layer.
 */

#ifndef _LOCAL_CODE_H_
#define	_LOCAL_CODE_H_

#include <stdbool.h>
#include <stdint.h>

#include <crypto/sha2/sha256.h>

struct appraisal;

#define	CODE_TOTP_LEN		32	/* the time code's secret */
#define	CODE_UNLOCK_LEN		32	/* the unlock value: PBKDF2 of the unlock passphrase */
#define	CODE_SECRET_LEN		(CODE_TOTP_LEN + CODE_UNLOCK_LEN)
#define	CODE_STEP_S		30
#define	CODE_DIGITS		6

struct code_state {
	bool		 configured;	/* at least one leaf is set */
	bool		 opened;	/* the TPM released the object */
	const char	*reason;	/* what happened, for the console and the diagnosis */
	unsigned int	 measured;	/* measurements folded into the register */
	uint8_t		 unlock[CODE_UNLOCK_LEN];	/* valid while opened, until code_wipe */
};

/* Fold the gate's measurements into the measure register's digest. */
void	code_extend(const struct appraisal *);
/* The one attempt of the boot (at the first call), then the cap. */
const struct code_state *code_state(void);
/* The digits for this second and for the next step; false without an opened object or an RTC. */
bool	code_digits(char now[static CODE_DIGITS + 1],
	    char next[static CODE_DIGITS + 1], unsigned int *left_s);
void	code_wipe(void);
/* RFC 6238, HMAC-SHA256, CODE_DIGITS digits, steps of CODE_STEP_S. */
void	code_totp(const uint8_t *secret, size_t len, uint64_t epoch,
	    char out[static CODE_DIGITS + 1]);

#endif /* _LOCAL_CODE_H_ */
