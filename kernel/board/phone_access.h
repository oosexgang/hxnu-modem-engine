/*
 * Who may read text messages, send them and call: the programs that are part of the system. An application somebody installed could
 * otherwise read a bank's codes, or send to a number that costs money, with one sysctl and nobody asked.
 */
#ifndef DARWIN_PHONE_ACCESS_H
#define DARWIN_PHONE_ACCESS_H

#include <stdbool.h>
#include <string.h>

/* Whether the program at PATH is the system's: where the image has its own, and no "..", which a vnode's path does not have. */
static inline bool
phone_path_allowed(const char *path)
{
	static const char *const ours[] = { "/Applications/", "/System/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/darwin/",
		"/private/var/staged_system_apps/" };

	if (strnstr(path, "/../", strlen(path)) != NULL) {
		return false;
	}
	for (unsigned i = 0; i < sizeof(ours) / sizeof(ours[0]); i++) {
		if (strncmp(path, ours[i], strlen(ours[i])) == 0) {
			return true;
		}
	}
	return false;
}

/* The same of the program that calls (bsd/dev/board/modem/phone_access.c). */
extern bool darwin_phone_allowed(void);

#endif /* DARWIN_PHONE_ACCESS_H */
