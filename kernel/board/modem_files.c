/*
 * The files the modem asks for by a path (bsd/dev/board/modem/tqftp.c) that the loader's pack does not have, read from the phone's own
 * storage: the partition its firmware is on, modem_a or modem_b.
 *
 * The loader keeps no folders, and brings what a driver can name beforehand. The modem names what it wants as it starts: shared objects
 * (image/modem_pr/so/665_0_0.mbn) and the networks' configurations (image/modem_pr/mcfg/..., some hundreds). Without them it stays offline,
 * and answers "device not ready" when it is asked to go online (POCO X5 Pro, 31.12.2026).
 *
 * Which of the two partitions: the one whose modem.mdt is the image's that was started, byte for byte. After an update the other has
 * another version's files. The partition is read and never written.
 */
#include <sys/param.h>
#include <sys/errno.h>
#include <kern/kalloc.h>
#include <libkern/libkern.h>
#include <sys/board/storage.h>
#include "fat_read.h"
#include "firmware.h"
#include "kernel.h"
#include "mpss.h"

#define MODEM_MDT_MAX           (1u << 20)

/* (all of it is used from the link's thread alone, a request at a time) */
static struct fat_volume modem_volume;
static const char *modem_partition;             /* NULL: not found yet, or there is none */
static bool modem_looked;

static int
modem_read(void *context, uint64_t offset, uint8_t *to, uint64_t length)
{
	return darwin_ufs_read_partition(context, offset, to, length, NULL);
}

/* The file at PATH of the volume, in memory of its own. False: there is none, it is empty or larger than MOST, or not to be read. */
static bool
modem_load(struct fat_volume *volume, const char *path, uint64_t most, struct darwin_firmware *file)
{
	struct fat_file found;
	uint8_t *data;
	int error = fat_find(volume, path, &found);

	if (error == 0 && (found.size == 0 || found.size > most)) {
		error = found.size == 0 ? ENOENT : EFBIG;
	}
	if (error == 0) {
		data = kalloc_data(found.size, Z_WAITOK);
		error = data == NULL ? ENOMEM : fat_load(volume, &found, data);
		if (error == 0) {
			*file = (struct darwin_firmware){ .data = data, .size = found.size, .ours = true };
			return true;
		}
		if (data != NULL) {
			kfree_data(data, found.size);
		}
	}
	if (error != ENOENT) {
		darwin_mpss_tell("mpss: files: %s of the phone's partition: error %d\n", path, error);
	}
	return false;
}

/* The partition the image that runs came from. */
static bool
modem_open(void)
{
	static const char *const names[] = { "modem_a", "modem_b", "modem" };
	struct darwin_firmware ours, theirs;

	if (modem_looked) {
		return modem_partition != NULL;
	}
	if (!darwin_firmware_read(&ours, "fw", "modem.mdt", MODEM_MDT_MAX)) {
		return false;
	}
	modem_looked = true;
	modem_volume = (struct fat_volume){ .read = modem_read, .window = kalloc_data(FAT_WINDOW, Z_WAITOK) };
	for (unsigned i = 0; i < countof(names) && modem_partition == NULL && modem_volume.window != NULL; i++) {
		modem_volume.context = (void *)(uintptr_t)names[i];
		if (darwin_ufs_read_partition(names[i], 0, NULL, 0, &modem_volume.size) != 0 || !fat_open(&modem_volume) ||
		    !modem_load(&modem_volume, "image/modem.mdt", MODEM_MDT_MAX, &theirs)) {
			continue;
		}
		if (theirs.size == ours.size && memcmp(theirs.data, ours.data, (size_t)ours.size) == 0) {
			modem_partition = names[i];
		}
		darwin_firmware_release(&theirs);
	}
	darwin_firmware_release(&ours);
	if (modem_partition != NULL) {
		darwin_mpss_tell("mpss: files: the modem's folders are read from the phone's partition %s (FAT%d)\n", modem_partition,
		    modem_volume.wide ? 32 : 16);
	} else {
		darwin_mpss_tell("mpss: files: NO PARTITION OF THE PHONE'S HAS THE FIRMWARE THAT RUNS: the modem gets none of its folders\n");
		if (modem_volume.window != NULL) {
			kfree_data(modem_volume.window, FAT_WINDOW);
			modem_volume.window = NULL;
		}
	}
	return modem_partition != NULL;
}

bool
darwin_modem_file(struct darwin_firmware *file, const char *path, uint64_t most)
{
	*file = (struct darwin_firmware){ 0 };
	return modem_open() && modem_load(&modem_volume, path, most, file);
}
