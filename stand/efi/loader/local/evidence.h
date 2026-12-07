/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * evidence.h -- the ledger: what this boot has seen so far, across phases.
 *
 * Gates appraise, actions react, and both leave a trace here: per phase the
 * appraised gates and their verdicts, the actions that fired, and the
 * interactive facts a prompt produces (attempts, dwell, cadence). The
 * ledger is the input of the KERNEL-phase providers (measure_ledger_*,
 * measure_time_prompt, measure_attempts) and of the handover word; it is
 * never published in clear -- the taint bit in particular reaches
 * earlboot only inside the word. The duress bit is the TPM's verdict
 * (tpm_keyfile.h), never a hash comparison in the loader.
 *
 * Not a catalog: internal to the local layer.
 */

#ifndef _LOCAL_EVIDENCE_H_
#define	_LOCAL_EVIDENCE_H_

#include <stdbool.h>
#include <stdint.h>

#include <efi.h>			/* CHAR16 */
#include <crypto/sha2/sha256.h>

struct appraisal;

#define	EVIDENCE_GATES_MAX	16

struct evidence_entry {
	unsigned int	 phase;		/* enum phase */
	const char	*gate;
	unsigned int	 verdict;	/* enum verdict */
	unsigned int	 failed;	/* claims that failed */
	unsigned int	 skipped;	/* claims that skipped */
};

struct evidence {
	struct evidence_entry	 gates[EVIDENCE_GATES_MAX];
	unsigned int		 ngates;
	unsigned int		 failed_gates;	/* verdict FAIL, all phases */
	bool			 overflow;	/* a gate beyond EVIDENCE_GATES_MAX: counted, not listed */
	unsigned int		 prompted;	/* interactive actions fired */
	unsigned int		 attempts;	/* hidden lines read, all prompts */
	uint64_t		 prompt_ms;	/* summed dwell at prompts */
	uint64_t		 cadence_ms;	/* longest pause between two keys */
	bool			 duress;	/* the TPM opened the duress object */
	bool			 taint;		/* taint_act fired (a policy decision) */
	bool			 unlocked;	/* unlock_act took the passphrase (the owner's override) */
	bool			 code;		/* unlock_act took the TPM's unlock value (code.h): the quiet boot */
	bool			 rescue;	/* offer_act: the owner chose the rescue root (acknowledged) */
	char			 rescue_root[128];	/* the rescue root, set as vfs.root.mountfrom at the end of the kernel phase */
	char			 rescue_keyfile[128];	/* the card's GELI key file, loaded at the kernel phase */
	char			 rescue_keytype[64];	/* its preload type, <provider>:geli_keyfile0 */
	bool			 silence;	/* silence_act: no publish */
	int			 argc;		/* the LoadOptions, kept from BOOT */
	CHAR16			**argv;
};

const struct evidence	*evidence(void);

/* --- notes, written by policy.c and the actions --- */
void	evidence_args(int argc, CHAR16 *argv[]);
void	evidence_note_appraisal(unsigned int phase, const struct appraisal *);
void	evidence_note_action(const char *name);	/* counts the interactive ones */
void	evidence_note_prompted(void);		/* an action that decides at run time whether it asks */
void	evidence_note_attempt(void);
void	evidence_note_prompt(uint64_t dwell_ms, uint64_t cadence_ms);
void	evidence_set_duress(void);
void	evidence_set_taint(void);
void	evidence_set_unlocked(void);
void	evidence_set_code(void);
void	evidence_set_rescue(const char *);
void	evidence_set_rescue_keyfile(const char *, const char *);
void	evidence_set_silence(void);

/* the RECORD_F_* word of this boot: the record's flags and the handover word's */
uint8_t	evidence_flags(void);

/* sha256 over the ledger's canonical rendering (the handover word's input) */
void	evidence_digest(uint8_t out[static SHA256_DIGEST_LENGTH]);

#endif /* _LOCAL_EVIDENCE_H_ */
