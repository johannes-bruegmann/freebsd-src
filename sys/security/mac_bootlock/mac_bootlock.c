/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * mac_bootlock -- the loader's evidence is immutable in the kernel.
 *
 * The EFI loader's platform-trust gates publish what they measured to kenv
 * under loader.trust.<gate>.<leaf> (and the handover word for earlboot).
 * KENV_SET/KENV_UNSET need PRIV_KENV_SET/UNSET, i.e. root -- so root could
 * scrub the evidence before earlboot reads it. This policy refuses every
 * set and unset of a name under the protected prefixes for every
 * credential, root included, and counts the attempts (a refused scrub is
 * itself a finding: security.mac.bootlock.denied).
 *
 * Reading is root's: the namespace carries the salt of the answers, the
 * hash of the answer typed at this boot and the state of the duress
 * counter, and whether the names are there at all tells the decoy from the
 * real root. A get of a protected name and every dump (the hook sees no
 * names, so a dump is whole or refused) need the privilege that setting
 * kenv needs -- root outside a jail. earlboot and elvbootd run as root.
 * Refused reads are not counted: any user's kenv(1) would raise the
 * finding.
 *
 * The mask: some leaves are secrets with one reader. earlboot classifies
 * the answer typed at this boot and has no further use for its hash, nor
 * has anyone for the salt. The loader hands the leaves that may go in
 * elvboot.kenv.mask (words, from the signed loader.trust.conf; elebake
 * writes it from ELEBAKE_KENV_MASK); the policy takes it once, as a
 * tunable, and lets root unset loader.trust.<gate>.<leaf> for exactly
 * these leaves. Setting stays refused, so a masked leaf never comes back.
 * No mask, nothing may go.
 *
 * Assumes: the module is loaded by the LOADER (loader.conf
 * mac_bootlock_load="YES", covered by the veriexec manifest) so it is in
 * place before init runs, and mac_veriexec/securelevel keep root from
 * unloading modules later. It is not unloadable by design
 * (no MPC_LOADTIME_FLAG_UNLOADOK). What it does not do: it protects the
 * NAMES, not the truth -- a loader that never ran leaves nothing to
 * protect, which earlboot detects as the empty namespace.
 *
 * Precedent: mac_veriexec, mac_ntpd (the small policies).
 */

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/priv.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/ucred.h>

#include <security/mac/mac_policy.h>

SYSCTL_DECL(_security_mac);

static SYSCTL_NODE(_security_mac, OID_AUTO, bootlock,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "elvboot: loader evidence immutability");

static int bootlock_enabled = 1;
SYSCTL_INT(_security_mac_bootlock, OID_AUTO, enabled, CTLFLAG_RD,
    &bootlock_enabled, 0, "protection of loader.trust.* and elvboot.* is on");

static unsigned long bootlock_denied = 0;
SYSCTL_ULONG(_security_mac_bootlock, OID_AUTO, denied, CTLFLAG_RD,
    &bootlock_denied, 0, "refused kenv set/unset attempts under the prefixes");

static char bootlock_mask[256] = "";
SYSCTL_STRING(_security_mac_bootlock, OID_AUTO, mask, CTLFLAG_RDTUN,
    bootlock_mask, sizeof(bootlock_mask),
    "leaves of loader.trust.<gate> that root may unset");
TUNABLE_STR("elvboot.kenv.mask", bootlock_mask, sizeof(bootlock_mask));

/* The protected prefixes: the loader's publications and elvboot's own. */
static const char *const bootlock_prefixes[] = {
	"loader.trust.",
	"elvboot.",
	NULL
};

static int
bootlock_protected(const char *name)
{
	const char *const *p;

	if (name == NULL)
		return (0);
	for (p = bootlock_prefixes; *p != NULL; p++)
		if (strncmp(name, *p, strlen(*p)) == 0)
			return (1);
	return (0);
}

/* The name is loader.trust.<gate>.<leaf> with a leaf the mask carries. */
static int
bootlock_masked(const char *name)
{
	const char *leaf, *w, *e;
	size_t n;

	if (strncmp(name, "loader.trust.", 13) != 0)
		return (0);
	leaf = strchr(name + 13, '.');
	if (leaf == NULL || leaf[1] == '\0')
		return (0);
	leaf++;
	n = strlen(leaf);
	for (w = bootlock_mask; *w != '\0'; w = e) {
		while (*w == ' ')
			w++;
		for (e = w; *e != '\0' && *e != ' '; e++)
			;
		if ((size_t)(e - w) == n && strncmp(w, leaf, n) == 0)
			return (1);
	}
	return (0);
}

static int
bootlock_kenv_check_set(struct ucred *cred __unused, char *name,
    char *value __unused)
{
	if (!bootlock_protected(name))
		return (0);
	atomic_add_long(&bootlock_denied, 1);
	return (EPERM);
}

static int
bootlock_kenv_check_unset(struct ucred *cred __unused, char *name)
{
	if (!bootlock_protected(name) || bootlock_masked(name))
		return (0);
	atomic_add_long(&bootlock_denied, 1);
	return (EPERM);
}

static int
bootlock_kenv_check_get(struct ucred *cred, char *name)
{
	if (!bootlock_protected(name))
		return (0);
	return (priv_check_cred(cred, PRIV_KENV_SET));
}

static int
bootlock_kenv_check_dump(struct ucred *cred)
{
	return (priv_check_cred(cred, PRIV_KENV_SET));
}

static struct mac_policy_ops bootlock_ops = {
	.mpo_kenv_check_dump = bootlock_kenv_check_dump,
	.mpo_kenv_check_get = bootlock_kenv_check_get,
	.mpo_kenv_check_set = bootlock_kenv_check_set,
	.mpo_kenv_check_unset = bootlock_kenv_check_unset,
};

MAC_POLICY_SET(&bootlock_ops, mac_bootlock, "elvboot/bootlock", 0, NULL);
