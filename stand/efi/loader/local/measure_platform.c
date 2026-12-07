/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Johannes Brügmann
 */

/*
 * measure_platform.c -- what else the firmware brought up (measurement.h):
 * our own image, every loaded EFI image, the ACPI tables, the non-volatile
 * variables, the PCI device list. All are "learned" baselines: site mk
 * cannot compute them from userland, elebake records the value a trusted
 * boot published (stage baseline learn).
 */

#include <stand.h>
#include <string.h>

#include <efi.h>
#include <efilib.h>
#include <efichar.h>
#include <efipciio.h>

#include <crypto/sha2/sha256.h>

#include "measurement.h"

static EFI_GUID imgid = LOADED_IMAGE_PROTOCOL;
static EFI_GUID pciio_guid = EFI_PCI_IO_PROTOCOL_GUID;

/*
 * --- sets, and the lists behind them ---
 *
 * AcpiTables and EfiVariables claim a SET the stage names (add
 * semantics, never an exclusion): LOADER_TRUST_ACPI_SET and
 * LOADER_TRUST_EFIVARS_SET, comma-separated identities -- an ACPI table as
 * <signature>/<OEM table id> (thirty SSDTs tell apart only so; a second
 * table of one identity carries an ordinal, item_unique), an EFI
 * variable as <guid's first word>/<name> (at most 40 characters of the
 * name; two variables that share an identity tell apart by the ordinal). The
 * identities are written in one alphabet, item_char. The digest runs over the members'
 * digests in the set's order, so neither the firmware's enumeration order
 * nor an item outside the set can move it; a member the firmware no longer
 * shows hashes as missing. An empty set measures nothing: not configured is
 * not claimed, the claim is skipped.
 *
 * For choosing the set, every item the firmware shows is published, one
 * entry each with an 8-hex digest -- members and non-members alike, the
 * digest is the evidence of what moves -- comma-joined into
 * loader.trust.list.<what>.<n> of at most LIST_CHUNK characters (the kernel
 * drops longer loader strings). elvbootd's inventory_record_act files them
 * per boot; stage inventory show/add work from those.
 */
#define	LIST_CHUNK	200

#ifndef LOADER_TRUST_ACPI_SET
#define	LOADER_TRUST_ACPI_SET		""
#endif
#ifndef LOADER_TRUST_EFIVARS_SET
#define	LOADER_TRUST_EFIVARS_SET	""
#endif
/* every identity any inventory record ever listed: not in the set on purpose, not foreign either */
#ifndef LOADER_TRUST_ACPI_KNOWN
#define	LOADER_TRUST_ACPI_KNOWN		""
#endif
#ifndef LOADER_TRUST_EFIVARS_KNOWN
#define	LOADER_TRUST_EFIVARS_KNOWN	""
#endif

#define	ITEM_IDLEN	56

struct item {
	char		id[ITEM_IDLEN];
	uint32_t	size;
	uint32_t	attrs;
	uint8_t		digest[SHA256_DIGEST_LENGTH];
};

/*
 * The identity's alphabet: letters, digits, _ . and -, anything else as _.
 * A comma, a colon and a slash are the lists' syntax, ~ starts the ordinal,
 * and the identities travel on: into a boot record, into elebake's sets and
 * known lists, into a make file. No name the firmware holds -- a table's
 * signature, a variable's name, a file's name -- brings another character
 * there.
 */
static char
item_char(unsigned int c)
{
	return (((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	    (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') ?
	    (char)c : '_');
}

struct kenv_list {
	const char	*what;
	unsigned int	 seq;
	size_t		 len;
	char		 buf[LIST_CHUNK + 1];
};

static void
list_flush(struct kenv_list *l)
{
	char name[48];

	if (l->len == 0)
		return;
	snprintf(name, sizeof(name), "loader.trust.list.%s.%u", l->what,
	    l->seq++);
	setenv(name, l->buf, 1);
	l->len = 0;
	l->buf[0] = '\0';
}

static void
list_add(struct kenv_list *l, const char *entry)
{
	size_t n = strlen(entry);

	if (n > LIST_CHUNK)
		return;
	if (l->len + (l->len ? 1 : 0) + n > LIST_CHUNK)
		list_flush(l);
	if (l->len)
		l->buf[l->len++] = ',';
	memcpy(l->buf + l->len, entry, n + 1);
	l->len += n;
}

/* 8 hex digits of a digest: enough to tell boots apart in a list. */
static void
hex8(const uint8_t d[SHA256_DIGEST_LENGTH], char out[9])
{
	snprintf(out, 9, "%02x%02x%02x%02x", d[0], d[1], d[2], d[3]);
}

/*
 * The set's digest over the items: each member's digest in the set's
 * order, a member not among the items as "missing:<id>". false iff the set
 * is empty. Publishes loader.trust.list.<what>.set = members=N,missing=M.
 */
static bool
set_digest(const char *what, const char *set, const struct item *items,
    unsigned int n, uint8_t out[SHA256_DIGEST_LENGTH])
{
	SHA256_CTX ctx;
	const char *p = set;
	char id[ITEM_IDLEN], name[48], text[48];
	size_t k;
	unsigned int i, members = 0, missing = 0;

	if (*set == '\0')
		return (false);
	SHA256_Init(&ctx);
	while (*p != '\0') {
		for (k = 0; p[k] != '\0' && p[k] != ','; k++)
			;
		if (k > 0 && k < sizeof(id)) {
			memcpy(id, p, k);
			id[k] = '\0';
			for (i = 0; i < n; i++)
				if (strcmp(items[i].id, id) == 0)
					break;
			if (i < n)
				SHA256_Update(&ctx, items[i].digest,
				    SHA256_DIGEST_LENGTH);
			else {
				SHA256_Update(&ctx, "missing:", 8);
				SHA256_Update(&ctx, id, k);
				missing++;
			}
			members++;
		}
		p += k;
		while (*p == ',')
			p++;
	}
	SHA256_Final(out, &ctx);
	snprintf(name, sizeof(name), "loader.trust.list.%s.set", what);
	snprintf(text, sizeof(text), "members=%u,missing=%u", members, missing);
	setenv(name, text, 1);
	return (true);
}

/* --- our own image --- */

struct measurement
measure_image(int argc __unused, CHAR16 *argv[] __unused)
{
	struct measurement m = { .name = "RunningImage", .type = MEAS_SHA256 };
	EFI_LOADED_IMAGE *img;

	if (EFI_ERROR(BS->HandleProtocol(IH, &imgid, (void **)&img)))
		return (m);
	if (img->ImageBase == NULL || img->ImageSize == 0)
		return (m);
	measurement_sha256(img->ImageBase, (size_t)img->ImageSize, m.value.digest);
	m.present = true;
	return (m);
}

/* --- every loaded image, in handle order --- */

/*
 * LoadedImages claims a SET too: three boots, three digests,
 * two of them with the same signed loader -- the firmware does not load
 * its images reproducibly, so what is claimed is what the owner took in.
 * An image is identified by the last node of its file path: a firmware
 * volume file by its GUID's first word (fv/<8 hex>), a file by its base
 * name (file/<name>), anything else by a digest of the whole path
 * (dp/<8 hex>), an image without a path by its handle index (img/<n>).
 * The digest is the image's contents. The loader itself is listed like
 * the rest (file/BOOTX64.EFI); taking it into the set makes the compiled
 * digest circular -- PcrBank covers the loader, the set need not.
 */
#ifndef LOADER_TRUST_IMAGES_SET
#define	LOADER_TRUST_IMAGES_SET	""
#endif
#ifndef LOADER_TRUST_IMAGES_KNOWN
#define	LOADER_TRUST_IMAGES_KNOWN	""
#endif

#define	IMAGES_MAX	512
static struct item image_items[IMAGES_MAX];
static unsigned int images_n;		/* items enumerated by measure_images */
static bool images_done, images_overflow;

/* PI: a file in a firmware volume, MEDIA_DEVICE_PATH subtype 6 (not in efidevp.h) */
#define	MEDIA_PIWG_FW_FILE_DP	0x06
typedef struct {
	EFI_DEVICE_PATH	Header;
	EFI_GUID	FvFileName;
} FV_FILEPATH_DEVICE_PATH;

static void
image_item_id(EFI_LOADED_IMAGE *img, unsigned int index, char *id, size_t sz)
{
	EFI_DEVICE_PATH *dp = img->FilePath, *last;
	uint8_t d[SHA256_DIGEST_LENGTH];

	if (dp == NULL) {
		snprintf(id, sz, "img/%u", index);
		return;
	}
	last = efi_devpath_last_node(dp);
	if (last != NULL && DevicePathType(last) == MEDIA_DEVICE_PATH) {
		if (DevicePathSubType(last) == MEDIA_PIWG_FW_FILE_DP &&
		    DevicePathNodeLength(last) >= sizeof(FV_FILEPATH_DEVICE_PATH)) {
			const FV_FILEPATH_DEVICE_PATH *fv = (const void *)last;

			snprintf(id, sz, "fv/%08x",
			    (unsigned int)fv->FvFileName.Data1);
			return;
		}
		if (DevicePathSubType(last) == MEDIA_FILEPATH_DP) {
			const FILEPATH_DEVICE_PATH *fp = (const void *)last;
			size_t n = (DevicePathNodeLength(last) -
			    __offsetof(FILEPATH_DEVICE_PATH, PathName)) / sizeof(CHAR16);
			size_t i, start = 0, k = 5;

			/* the base name, in the identity's alphabet */
			for (i = 0; i < n && fp->PathName[i] != 0; i++)
				if (fp->PathName[i] == '\\' || fp->PathName[i] == '/')
					start = i + 1;
			snprintf(id, sz, "file/");
			for (i = start; i < n && fp->PathName[i] != 0 && k + 1 < sz; i++)
				id[k++] = item_char(fp->PathName[i]);
			id[k] = '\0';
			if (k == 5 && k + 1 < sz) {
				id[k++] = '-';
				id[k] = '\0';
			}
			return;
		}
	}
	measurement_sha256(dp, (size_t)efi_devpath_length(dp), d);
	snprintf(id, sz, "dp/%02x%02x%02x%02x", d[0], d[1], d[2], d[3]);
}

/*
 * An identity the n items before it carry already gets an ordinal, in the
 * order of enumeration: fv/4ac99a7c, fv/4ac99a7c~2, fv/4ac99a7c~3. The same
 * firmware volume file loaded more than once -- illyria: 28 of 333 images,
 * a driver in its DXE and its SMM copy, with different contents -- and two
 * ACPI tables of one signature and OEM table id. Distinct identities, so
 * each can be in the set; without the ordinal the set's digest would take
 * the first of them for every one.
 */
static void
item_unique(const struct item *items, struct item *it, unsigned int n)
{
	unsigned int i, k = 1;
	size_t len = strlen(it->id);
	char base[ITEM_IDLEN];

	memcpy(base, it->id, len + 1);
	for (i = 0; i < n; i++) {
		size_t l = strlen(items[i].id);

		if (strncmp(items[i].id, base, len) == 0 &&
		    (l == len || items[i].id[len] == '~'))
			k++;
	}
	if (k > 1)
		snprintf(it->id, sizeof(it->id), "%s~%u", base, k);
}

struct measurement
measure_images(int argc __unused, CHAR16 *argv[] __unused)
{
	struct measurement m = { .name = "LoadedImages", .type = MEAS_SHA256 };
	struct kenv_list l = { .what = "images" };
	struct item *it;
	EFI_HANDLE *handles = NULL;
	UINTN n = 0, i;
	EFI_LOADED_IMAGE *img;
	char entry[ITEM_IDLEN + 24], d8[9];
	bool overflow = false;

	if (EFI_ERROR(BS->LocateHandleBuffer(ByProtocol, &imgid, NULL, &n,
	    &handles)))
		return (m);
	images_n = 0;
	for (i = 0; i < n; i++) {
		if (EFI_ERROR(BS->HandleProtocol(handles[i], &imgid,
		    (void **)&img)))
			continue;
		if (img->ImageBase == NULL || img->ImageSize == 0)
			continue;
		if (images_n >= IMAGES_MAX) {
			overflow = true;
			break;
		}
		it = &image_items[images_n++];
		image_item_id(img, (unsigned int)i, it->id, sizeof(it->id));
		item_unique(image_items, it, images_n - 1);
		it->size = (uint32_t)img->ImageSize;
		it->attrs = 0;
		measurement_sha256(img->ImageBase, (size_t)img->ImageSize,
		    it->digest);
		hex8(it->digest, d8);
		snprintf(entry, sizeof(entry), "%s:%u:%s", it->id, it->size, d8);
		list_add(&l, entry);
	}
	BS->FreePool(handles);
	list_flush(&l);
	images_done = true;
	images_overflow = overflow;
	if (overflow)
		return (m);		/* an incomplete inventory claims nothing */
	if (!set_digest("images", LOADER_TRUST_IMAGES_SET, image_items,
	    images_n, m.value.digest))
		return (m);
	m.present = true;
	return (m);
}

void
diagnose_images(int argc __unused, CHAR16 *argv[] __unused, struct diagnosis *d)
{
	d->leaf = "images.count";
	snprintf(d->text, sizeof(d->text), "%u", images_n);
}

/* --- ACPI tables --- */

static EFI_GUID acpi20_guid = ACPI_20_TABLE_GUID;
static EFI_GUID acpi10_guid = ACPI_TABLE_GUID;

#define	ACPI_MAX	96
static struct item acpi_items[ACPI_MAX];
static unsigned int acpi_n;		/* items enumerated by measure_acpi */
static bool acpi_done, acpi_overflow;

static uint32_t
rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	    (uint32_t)p[3] << 24);
}

static uint64_t
rd64(const uint8_t *p)
{
	return ((uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32);
}

/*
 * <signature>/<OEM table id>: the table header's bytes 0-3 and 16-23, the
 * id without trailing blanks, both in the identity's alphabet (item_char:
 * the signature ASF! is listed as ASF_).
 */
static void
acpi_item_id(const uint8_t *t, char *id, size_t sz)
{
	size_t n = 0, i, end = 24;

	for (i = 0; i < 4 && n + 2 < sz; i++)
		id[n++] = item_char(t[i]);
	id[n++] = '/';
	while (end > 16 && (t[end - 1] == ' ' || t[end - 1] == '\0'))
		end--;
	for (i = 16; i < end && n + 1 < sz; i++)
		id[n++] = item_char(t[i]);
	if (id[n - 1] == '/' && n + 1 < sz)
		id[n++] = '-';
	id[n] = '\0';
}

/*
 * One table into the items and the list: its digest over the Length bytes.
 * A table the items have no room for sets *overflow.
 */
static void
acpi_table_note(uint64_t phys, unsigned int *n, bool *overflow,
    struct kenv_list *l)
{
	const uint8_t *t = (const uint8_t *)(uintptr_t)phys;
	struct item *it;
	uint32_t len;
	char entry[ITEM_IDLEN + 24], d8[9];

	if (t == NULL)
		return;
	len = rd32(t + 4);
	if (len < 36 || len > 16 * 1024 * 1024)
		return;
	if (*n >= ACPI_MAX) {
		*overflow = true;
		return;
	}
	it = &acpi_items[(*n)++];
	acpi_item_id(t, it->id, sizeof(it->id));
	item_unique(acpi_items, it, *n - 1);
	it->size = len;
	it->attrs = 0;
	measurement_sha256(t, len, it->digest);
	hex8(it->digest, d8);
	snprintf(entry, sizeof(entry), "%s:%u:%s", it->id, len, d8);
	list_add(l, entry);
}

/*
 * The address of the DSDT a FADT names, 0 when it names none: X_DSDT
 * (offset 140) when the table reaches that far and the field is set, else
 * DSDT (offset 40). The kernel chooses the same way (ACPICA,
 * AcpiTbSelectAddress).
 */
static uint64_t
fadt_dsdt(const uint8_t *t)
{
	uint32_t len = rd32(t + 4);

	if (len >= 148 && rd64(t + 140) != 0)
		return (rd64(t + 140));
	if (len >= 44)
		return (rd32(t + 40));
	return (0);
}

/*
 * One entry of the XSDT or RSDT, and behind a FADT the DSDT: no root table
 * lists it, the FADT alone points to it.
 */
static void
acpi_entry_note(uint64_t phys, unsigned int *n, bool *overflow,
    struct kenv_list *l)
{
	const uint8_t *t = (const uint8_t *)(uintptr_t)phys;

	acpi_table_note(phys, n, overflow, l);
	if (t != NULL && memcmp(t, "FACP", 4) == 0)
		acpi_table_note(fadt_dsdt(t), n, overflow, l);
}

struct measurement
measure_acpi(int argc __unused, CHAR16 *argv[] __unused)
{
	struct measurement m = { .name = "AcpiTables", .type = MEAS_SHA256 };
	struct kenv_list l = { .what = "acpi" };
	const uint8_t *rsdp, *xsdt, *rsdt;
	uint32_t len, i, cnt;
	uint64_t addr;
	unsigned int n = 0;
	bool overflow = false;

	rsdp = efi_get_table(&acpi20_guid);
	if (rsdp == NULL)
		rsdp = efi_get_table(&acpi10_guid);
	if (rsdp == NULL || memcmp(rsdp, "RSD PTR ", 8) != 0)
		return (m);
	/* revision 2: XSDT with 64-bit pointers; else RSDT with 32-bit */
	if (rsdp[15] >= 2 && (addr = rd64(rsdp + 24)) != 0) {
		xsdt = (const uint8_t *)(uintptr_t)addr;
		len = rd32(xsdt + 4);
		if (len < 36)
			return (m);
		cnt = (len - 36) / 8;
		for (i = 0; i < cnt; i++)
			acpi_entry_note(rd64(xsdt + 36 + 8 * i), &n, &overflow,
			    &l);
	} else {
		rsdt = (const uint8_t *)(uintptr_t)rd32(rsdp + 16);
		if (rsdt == NULL)
			return (m);
		len = rd32(rsdt + 4);
		if (len < 36)
			return (m);
		cnt = (len - 36) / 4;
		for (i = 0; i < cnt; i++)
			acpi_entry_note(rd32(rsdt + 36 + 4 * i), &n, &overflow,
			    &l);
	}
	list_flush(&l);
	acpi_n = n;
	acpi_done = true;
	acpi_overflow = overflow;
	if (overflow)
		return (m);		/* an incomplete inventory claims nothing */
	if (!set_digest("acpi", LOADER_TRUST_ACPI_SET, acpi_items, n,
	    m.value.digest))
		return (m);
	m.present = true;
	return (m);
}

/* --- non-volatile EFI variables --- */

/* elvboot's own variables change every boot by design: excluded. */
static EFI_GUID elv_guid = { 0xe1b00747, 0x5e1f, 0x4c0d,
    { 0x9a, 0x0e, 0x00, 0x00, 0x00, 0xe1, 0xb0, 0x07 } };

#define	EFIVARS_MAX	400
static struct item efi_items[EFIVARS_MAX];
static unsigned int efi_n;		/* items enumerated by measure_efivars */
static bool efi_done;
static bool efi_overflow;		/* more than EFIVARS_MAX, or the enumeration broke off */

/*
 * A member's digest says which variable it is and not only what it holds:
 * the whole GUID, the attributes (four bytes, low byte first), the whole
 * name with its terminator as the firmware gave it, and the digest of the
 * value. The identity carries the GUID's first word and a cut name in the
 * identity's alphabet, so two variables can share one; here they differ.
 * Attributes that changed -- RT on a variable that was boot-services only,
 * the authenticated-write bit gone -- move the set like a changed value.
 * The list keeps the value's digest: it is the evidence of what moves, and
 * it stays comparable with the records of earlier loaders.
 */
static void
efivar_member_digest(const EFI_GUID *guid, UINT32 attrs, const CHAR16 *name,
    const uint8_t value[SHA256_DIGEST_LENGTH],
    uint8_t out[SHA256_DIGEST_LENGTH])
{
	SHA256_CTX ctx;
	uint8_t a[4];
	size_t n;

	a[0] = attrs & 0xff;
	a[1] = (attrs >> 8) & 0xff;
	a[2] = (attrs >> 16) & 0xff;
	a[3] = (attrs >> 24) & 0xff;
	for (n = 0; name[n] != 0; n++)
		;
	SHA256_Init(&ctx);
	SHA256_Update(&ctx, guid, sizeof(*guid));
	SHA256_Update(&ctx, a, sizeof(a));
	SHA256_Update(&ctx, name, (n + 1) * sizeof(CHAR16));
	SHA256_Update(&ctx, value, SHA256_DIGEST_LENGTH);
	SHA256_Final(out, &ctx);
}

struct measurement
measure_efivars(int argc __unused, CHAR16 *argv[] __unused)
{
	struct measurement m = { .name = "EfiVariables", .type = MEAS_SHA256 };
	struct kenv_list l = { .what = "efivars" };
	struct item *it;
	char entry[ITEM_IDLEN + 32], ascii[41], d8[9];
	CHAR16 *name;
	EFI_GUID guid;
	UINTN nsz, dsz, cap = 1024;
	UINT32 attrs;
	uint8_t *data;
	uint8_t value[SHA256_DIGEST_LENGTH];
	EFI_STATUS st;
	unsigned int n = 0;
	bool overflow = false;

	name = malloc(cap * sizeof(CHAR16));
	if (name == NULL)
		return (m);
	name[0] = 0;
	for (;;) {
		nsz = cap * sizeof(CHAR16);
		st = RS->GetNextVariableName(&nsz, name, &guid);
		if (st == EFI_NOT_FOUND)
			break;
		if (st == EFI_BUFFER_TOO_SMALL) {
			CHAR16 *bigger;
			UINTN had = cap;

			cap = nsz / sizeof(CHAR16) + 16;
			bigger = malloc(cap * sizeof(CHAR16));
			if (bigger == NULL) {
				overflow = true;
				break;
			}
			memcpy(bigger, name, had * sizeof(CHAR16));
			free(name);
			name = bigger;
			continue;
		}
		if (EFI_ERROR(st)) {
			overflow = true;
			break;
		}
		if (memcmp(&guid, &elv_guid, sizeof(guid)) == 0)
			continue;
		dsz = 0;
		st = RS->GetVariable(name, &guid, &attrs, &dsz, NULL);
		if (st != EFI_BUFFER_TOO_SMALL)
			continue;
		if ((attrs & EFI_VARIABLE_NON_VOLATILE) == 0)
			continue;
		if (n >= EFIVARS_MAX) {
			overflow = true;
			break;
		}
		data = malloc(dsz);
		if (data == NULL) {
			overflow = true;
			break;
		}
		if (!EFI_ERROR(RS->GetVariable(name, &guid, &attrs, &dsz, data))) {
			UINTN i;

			for (i = 0; name[i] != 0 && i < sizeof(ascii) - 1; i++)
				ascii[i] = item_char(name[i]);
			if (i == 0)
				ascii[i++] = '-';
			ascii[i] = '\0';
			it = &efi_items[n++];
			snprintf(it->id, sizeof(it->id), "%08x/%s",
			    (unsigned int)guid.Data1, ascii);
			item_unique(efi_items, it, n - 1);
			it->size = (uint32_t)dsz;
			it->attrs = attrs;
			measurement_sha256(data, dsz, value);
			efivar_member_digest(&guid, attrs, name, value,
			    it->digest);
			hex8(value, d8);
			/* <guid's first word>/<name>:<attrs>:<size>:<the value's digest> */
			snprintf(entry, sizeof(entry), "%s:%x:%u:%s", it->id,
			    (unsigned int)attrs, (unsigned int)dsz, d8);
			list_add(&l, entry);
		}
		free(data);
	}
	free(name);
	list_flush(&l);
	efi_n = n;
	efi_done = true;
	efi_overflow = overflow;
	if (overflow)
		return (m);		/* an incomplete inventory claims nothing */
	if (!set_digest("efivars", LOADER_TRUST_EFIVARS_SET, efi_items, n,
	    m.value.digest))
		return (m);
	m.present = true;
	return (m);
}

/*
 * --- the items beside a set ---
 *
 * A set's digest runs over its members only: an item the firmware shows
 * beside them moves it by nothing. An ACPI table that was added -- an
 * injected SSDT is AML the kernel runs -- an EFI image that was loaded
 * beside the known ones -- a driver, an option ROM, the bootkit class --
 * a boot entry someone added, BootPrev after a boot through the boot
 * manager, HwErrRec0000 after a hardware event. These measurements count
 * the items that are neither members of the learned set nor known from any
 * earlier boot (LOADER_TRUST_<KIND>_KNOWN: every identity an imported
 * record listed -- what the owner saw and left out on purpose, a table or
 * a counter that moves every boot). 0 iff none. Absent when the set is
 * empty (not configured is not claimed) and when the inventory behind it
 * is not complete: it claims nothing.
 */

/* Is the identity a member of the compiled set? */
static bool
set_has(const char *set, const char *id)
{
	const char *p = set;
	size_t k, idlen = strlen(id);

	while (*p != '\0') {
		for (k = 0; p[k] != '\0' && p[k] != ','; k++)
			;
		if (k == idlen && memcmp(p, id, k) == 0)
			return (true);
		p += k;
		while (*p == ',')
			p++;
	}
	return (false);
}

struct foreign {
	unsigned int	count;
	char		names[200];	/* as many identities as fit, blank-joined */
};

static struct measurement
foreign_measure(const char *name, const struct item *items, unsigned int n,
    bool complete, const char *set, const char *known, struct foreign *f)
{
	struct measurement m = { .name = name, .type = MEAS_BYTE };
	unsigned int i;
	size_t used = 0;

	f->count = 0;
	f->names[0] = '\0';
	if (set[0] == '\0' || !complete)
		return (m);
	for (i = 0; i < n; i++) {
		if (set_has(set, items[i].id) || set_has(known, items[i].id))
			continue;
		f->count++;
		if (used + strlen(items[i].id) + 2 < sizeof(f->names)) {
			if (used > 0)
				f->names[used++] = ' ';
			(void)strlcpy(f->names + used, items[i].id,
			    sizeof(f->names) - used);
			used += strlen(items[i].id);
		}
	}
	m.present = true;
	m.value.byte = f->count > 255 ? 255 : f->count;
	return (m);
}

static void
foreign_diagnose(const char *leaf, const struct foreign *f,
    struct diagnosis *d)
{
	d->leaf = leaf;
	snprintf(d->text, sizeof(d->text), "count=%u%s%s", f->count,
	    f->names[0] != '\0' ? " " : "", f->names);
}

static struct foreign efi_foreign, acpi_foreign, images_foreign;

/* A tell, not a prompt (gate tellwatch). */
struct measurement
measure_efivars_foreign(int argc __unused, CHAR16 *argv[] __unused)
{
	if (!efi_done)
		(void)measure_efivars(0, NULL);
	return (foreign_measure("EfiVarsForeign", efi_items, efi_n,
	    efi_done && !efi_overflow, LOADER_TRUST_EFIVARS_SET,
	    LOADER_TRUST_EFIVARS_KNOWN, &efi_foreign));
}

void
diagnose_efivars_foreign(int argc __unused, CHAR16 *argv[] __unused,
    struct diagnosis *d)
{
	foreign_diagnose("efivars.foreign", &efi_foreign, d);
}

struct measurement
measure_acpi_foreign(int argc __unused, CHAR16 *argv[] __unused)
{
	if (!acpi_done)
		(void)measure_acpi(0, NULL);
	return (foreign_measure("AcpiForeign", acpi_items, acpi_n,
	    acpi_done && !acpi_overflow, LOADER_TRUST_ACPI_SET,
	    LOADER_TRUST_ACPI_KNOWN, &acpi_foreign));
}

void
diagnose_acpi_foreign(int argc __unused, CHAR16 *argv[] __unused,
    struct diagnosis *d)
{
	foreign_diagnose("acpi.foreign", &acpi_foreign, d);
}

struct measurement
measure_images_foreign(int argc __unused, CHAR16 *argv[] __unused)
{
	if (!images_done)
		(void)measure_images(0, NULL);
	return (foreign_measure("ImagesForeign", image_items, images_n,
	    images_done && !images_overflow, LOADER_TRUST_IMAGES_SET,
	    LOADER_TRUST_IMAGES_KNOWN, &images_foreign));
}

void
diagnose_images_foreign(int argc __unused, CHAR16 *argv[] __unused,
    struct diagnosis *d)
{
	foreign_diagnose("images.foreign", &images_foreign, d);
}

/* --- PCI devices --- */

static unsigned int pci_n;

struct measurement
measure_pci(int argc __unused, CHAR16 *argv[] __unused)
{
	struct measurement m = { .name = "PciDevices", .type = MEAS_SHA256 };
	EFI_HANDLE *handles = NULL;
	UINTN n = 0, i;
	EFI_PCI_IO_PROTOCOL *pci;
	UINTN seg, bus, dev, fn;
	UINT32 id, cls;
	SHA256_CTX ctx;
	uint8_t rec[16];

	if (EFI_ERROR(BS->LocateHandleBuffer(ByProtocol, &pciio_guid, NULL,
	    &n, &handles)))
		return (m);
	SHA256_Init(&ctx);
	pci_n = 0;
	for (i = 0; i < n; i++) {
		if (EFI_ERROR(BS->HandleProtocol(handles[i], &pciio_guid,
		    (void **)&pci)))
			continue;
		if (EFI_ERROR(pci->GetLocation(pci, &seg, &bus, &dev, &fn)))
			continue;
		if (EFI_ERROR(pci->Pci.Read(pci, EfiPciIoWidthUint32, 0, 1, &id)))
			continue;
		if (EFI_ERROR(pci->Pci.Read(pci, EfiPciIoWidthUint32, 8, 1, &cls)))
			cls = 0;
		rec[0] = seg; rec[1] = bus; rec[2] = dev; rec[3] = fn;
		memcpy(rec + 4, &id, 4);
		memcpy(rec + 8, &cls, 4);
		memset(rec + 12, 0, 4);
		SHA256_Update(&ctx, rec, sizeof(rec));
		pci_n++;
	}
	BS->FreePool(handles);
	if (pci_n == 0)
		return (m);
	SHA256_Final(m.value.digest, &ctx);
	m.present = true;
	return (m);
}

void
diagnose_pci(int argc __unused, CHAR16 *argv[] __unused, struct diagnosis *d)
{
	d->leaf = "pci.count";
	snprintf(d->text, sizeof(d->text), "%u", pci_n);
}
