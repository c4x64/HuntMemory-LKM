// SPDX-License-Identifier: GPL-2.0
/*
 * Small helpers for rewriting the seq_file buffer in place.
 *
 * Filters registered with sg_proc_single_register() run after the original
 * show callback has produced output but before seq_read() copies it to
 * userspace, so editing m->buf is both safe and invisible to the reader.
 * Every helper keeps m->count consistent and never grows the buffer.
 */

#include <linux/kernel.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "singularity_core.h"

bool sg_seq_has(struct seq_file *m, const char *needle)
{
	if (!m || !m->buf || !m->count || !needle || !needle[0])
		return false;
	return strnstr(m->buf, needle, m->count) != NULL;
}

void sg_seq_set(struct seq_file *m, const char *text)
{
	size_t len;

	if (!m || !m->buf || !text)
		return;
	len = strlen(text);
	if (len > m->size)
		return;
	memcpy(m->buf, text, len);
	m->count = len;
}

/*
 * Remove whole records separated by @sep.  A record includes its trailing
 * separator.  @match returns true when the record must be dropped.
 */
void sg_seq_filter_records(struct seq_file *m, char sep,
			   bool (*match)(const char *rec, size_t len, void *arg),
			   void *arg)
{
	size_t r = 0, w = 0, len;
	char *buf;

	if (!m || !m->buf || !m->count || !match)
		return;

	buf = m->buf;
	len = m->count;
	while (r < len) {
		size_t start = r;
		size_t rec_len;

		while (r < len && buf[r] != sep)
			r++;
		if (r < len)
			r++;
		rec_len = r - start;

		if (match(buf + start, rec_len, arg))
			continue;
		if (w != start)
			memmove(buf + w, buf + start, rec_len);
		w += rec_len;
	}
	m->count = w;
}

/*
 * Replace the first occurrence of @needle with @replacement when the
 * replacement is not longer than the needle.  The tail is padded with spaces
 * so the rest of the record keeps its column alignment.
 */
bool sg_seq_replace(struct seq_file *m, const char *needle,
		    const char *replacement)
{
	size_t needle_len, repl_len;
	char *pos, *end;

	if (!m || !m->buf || !m->count || !needle || !replacement)
		return false;

	needle_len = strlen(needle);
	repl_len = strlen(replacement);
	if (!needle_len || repl_len > needle_len)
		return false;

	pos = strnstr(m->buf, needle, m->count);
	if (!pos)
		return false;

	end = m->buf + m->count;
	memcpy(pos, replacement, repl_len);
	if (repl_len < needle_len)
		memset(pos + repl_len, ' ', needle_len - repl_len);
	if (pos + needle_len > end)
		m->count = pos + needle_len - m->buf;
	return true;
}

/*
 * Replace the bytes already copied into a userspace read buffer.  Returns the
 * new byte count, or @count when the replacement does not fit.
 */
ssize_t sg_user_set(char __user *buf, size_t count, const char *text)
{
	size_t len;

	if (!buf || !text)
		return count;
	len = strlen(text);
	if (len > count)
		return count;
	if (copy_to_user(buf, text, len))
		return count;
	return len;
}
