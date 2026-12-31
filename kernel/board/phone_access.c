/*
 * The program that calls, for what only the system's own may do (bsd/dev/board/modem/phone_access.h): by the path of the file it runs from,
 * as the file system has it, not by a name it could give itself.
 */
#include <sys/param.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/proc_internal.h>
#include <sys/vnode.h>
#include "phone_access.h"

bool
darwin_phone_allowed(void)
{
	const proc_t p = current_proc();
	vnode_t vnode;
	char *path;
	int length = MAXPATHLEN;
	bool allowed = false;

	if (p == kernproc) {
		return true;
	}
	vnode = proc_getexecutablevnode(p);
	if (vnode == NULLVP) {
		return false;
	}
	path = zalloc(ZV_NAMEI);
	if (vn_getpath(vnode, path, &length) == 0) {
		allowed = phone_path_allowed(path);
	}
	zfree(ZV_NAMEI, path);
	vnode_put(vnode);
	return allowed;
}
