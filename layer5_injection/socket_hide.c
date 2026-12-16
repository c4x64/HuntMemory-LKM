// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 5: Socket Hiding
 *
 * CRITICAL LAYER - Network sockets reveal injected library communication
 * and connections to root management daemons. Complete hiding required.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/un.h>
#include <linux/socket.h>
#include <linux/inet.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/if_ether.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/net_namespace.h>
#include "singularity_core.h"

/* ============================================================================
 * Socket Syscall Hooks
 * ========================================================================= */

static sg_syscall_fn_t orig_socket;
static sg_syscall_fn_t orig_connect;
static sg_syscall_fn_t orig_bind;
static sg_syscall_fn_t orig_listen;
static sg_syscall_fn_t orig_accept;
static sg_syscall_fn_t orig_accept4;
static sg_syscall_fn_t orig_sendto;
static sg_syscall_fn_t orig_recvfrom;
static sg_syscall_fn_t orig_sendmsg;
static sg_syscall_fn_t orig_recvmsg;

static bool sg_unix_path_is_suspicious(const char *path)
{
	return strstr(path, "magisk") || strstr(path, "kernelsu") ||
	       strstr(path, "apatch") || strstr(path, "zygisk") ||
	       strstr(path, "lsposed") || strstr(path, "riru") ||
	       strstr(path, "singularity");
}

static asmlinkage long hooked_socket(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	int domain = a0;

	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "socket", "socket_created", domain);
	return orig_socket ? orig_socket(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_connect(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	struct sockaddr __user *uaddr =
		(struct sockaddr __user *)a1;
	int addrlen = a2;
	sa_family_t family;

	if (!sg_entry_find_pid_any(current->tgid) || !uaddr)
		goto out;

	if (addrlen < sizeof(family) ||
	    copy_from_user(&family, &uaddr->sa_family, sizeof(family)))
		goto out;

	if (family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
		struct sockaddr_in sin;

		if (copy_from_user(&sin, uaddr, sizeof(sin)) == 0) {
			char ip[INET_ADDRSTRLEN];

			snprintf(ip, sizeof(ip), "%pI4", &sin.sin_addr);
			sg_forensic_log(current->pid, "connect", ip,
					(int)ntohs(sin.sin_port));
		}
	} else if (family == AF_UNIX &&
		   addrlen > offsetof(struct sockaddr_un, sun_path)) {
		/*
		 * Abstract and short pathname addresses are shorter than a
		 * full sockaddr_un; requiring sizeof(sockaddr_un) skipped the
		 * check for every one of them.
		 */
		struct sockaddr_un sun;
		size_t alen = min_t(size_t, addrlen, sizeof(sun));

		memset(&sun, 0, sizeof(sun));
		if (copy_from_user(&sun, uaddr, alen) == 0) {
			sun.sun_path[sizeof(sun.sun_path) - 1] = '\0';
			if (sg_unix_path_is_suspicious(sun.sun_path)) {
				sg_forensic_log(current->pid, "connect",
						"blocked_unix_socket", 0);
				return -ECONNREFUSED;
			}
		}
	}
out:
	return orig_connect ? orig_connect(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_bind(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	unsigned int fd = a0;
	struct sockaddr __user *addr =
		(struct sockaddr __user *)a1;

	if (sg_entry_find_pid_any(current->tgid) && addr)
		sg_forensic_log(current->pid, "bind", "socket_bind", fd);
	return orig_bind ? orig_bind(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_listen(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	unsigned int fd = a0;

	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "listen", "socket_listen", fd);
	return orig_listen ? orig_listen(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_accept(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	unsigned int fd = a0;

	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "accept", "socket_accept", fd);
	return orig_accept ? orig_accept(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_accept4(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	unsigned int fd = a0;

	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "accept4", "socket_accept", fd);
	return orig_accept4 ? orig_accept4(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_sendto(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "sendto", "socket_send", 0);
	return orig_sendto ? orig_sendto(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_recvfrom(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "recvfrom", "socket_recv", 0);
	return orig_recvfrom ? orig_recvfrom(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_sendmsg(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "sendmsg", "socket_send", 0);
	return orig_sendmsg ? orig_sendmsg(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

static asmlinkage long hooked_recvmsg(unsigned long a0, unsigned long a1,
				 unsigned long a2, unsigned long a3,
				 unsigned long a4, unsigned long a5)
{
	if (sg_entry_find_pid_any(current->tgid))
		sg_forensic_log(current->pid, "recvmsg", "socket_recv", 0);
	return orig_recvmsg ? orig_recvmsg(a0, a1, a2, a3, a4, a5) : -ENOSYS;
}

/* ============================================================================
 * /proc/net/unix, /proc/net/tcp, /proc/net/udp Hiding
 * ========================================================================= */

static int (*orig_unix_seq_show)(struct seq_file *m, void *v);
static int (*orig_tcp_seq_show)(struct seq_file *m, void *v);
static int (*orig_udp_seq_show)(struct seq_file *m, void *v);

static bool sg_net_line_hidden(const char *line, size_t len)
{
	return strnstr(line, "zygisk", len) ||
	       strnstr(line, "magisk", len) ||
	       strnstr(line, "kernelsu", len) ||
	       strnstr(line, "apatch", len) ||
	       strnstr(line, "lsposed", len) ||
	       strnstr(line, "singularity", len) ||
	       strnstr(line, "cp32", len) ||
	       strnstr(line, "cp64", len);
}

static bool sg_net_port_hidden(const char *line, size_t len)
{
	/* /proc/net/tcp prints ports in hex after the address colon. */
	return strnstr(line, ":0539", len) ||	/* 1337  */
	       strnstr(line, ":7A69", len) ||	/* 31337 */
	       strnstr(line, ":15B3", len) ||	/* 5555  */
	       strnstr(line, ":15B2", len);	/* 5554  */
}

static int hooked_unix_seq_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;

	if (!orig_unix_seq_show)
		return 0;
	if (!sg_untrusted_caller())
		return orig_unix_seq_show(m, v);

	before = m->count;
	rc = orig_unix_seq_show(m, v);
	if (rc == 0 && m->count > before && m->buf &&
	    sg_net_line_hidden(m->buf + before, m->count - before)) {
		m->count = before;
		sg_forensic_log(current->pid, "proc_net_unix", "hidden_socket", 0);
	}
	return rc;
}

static int hooked_tcp_seq_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;

	if (!orig_tcp_seq_show)
		return 0;
	if (!sg_untrusted_caller())
		return orig_tcp_seq_show(m, v);

	before = m->count;
	rc = orig_tcp_seq_show(m, v);
	if (rc == 0 && m->count > before && m->buf &&
	    (sg_net_port_hidden(m->buf + before, m->count - before) ||
	     sg_net_line_hidden(m->buf + before, m->count - before))) {
		m->count = before;
		sg_forensic_log(current->pid, "proc_net_tcp", "hidden_port", 0);
	}
	return rc;
}

static int hooked_udp_seq_show(struct seq_file *m, void *v)
{
	size_t before;
	int rc;

	if (!orig_udp_seq_show)
		return 0;
	if (!sg_untrusted_caller())
		return orig_udp_seq_show(m, v);

	before = m->count;
	rc = orig_udp_seq_show(m, v);
	if (rc == 0 && m->count > before && m->buf &&
	    sg_net_port_hidden(m->buf + before, m->count - before)) {
		m->count = before;
		sg_forensic_log(current->pid, "proc_net_udp", "hidden_port", 0);
	}
	return rc;
}

/* ============================================================================
 * Unix Domain Socket Hiding
 * ========================================================================= */

static int unix_stream_connect_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "unix_connect", "probed", 0);
	return 0;
}

static int unix_dgram_sendmsg_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	if (sg_forensic_is_ac_pid(current->tgid))
		sg_forensic_log(current->pid, "unix_sendmsg", "probed", 0);
	return 0;
}

/* ============================================================================
 * Netfilter Hooks (Kernel-level packet filtering)
 * ========================================================================= */

static struct nf_hook_ops g_nf_ops_in;
static struct nf_hook_ops g_nf_ops_out;

static bool sg_port_is_suspicious(__be16 port)
{
	unsigned int p = ntohs(port);

	/* 5555/5554 are the ADB transport ports - never drop those. */
	return p == 1337 || p == 31337;
}

/*
 * Both hooks parse the L3/L4 headers of arbitrary packets.  skb->data is not
 * guaranteed to hold the whole header and a crafted ihl can point outside the
 * buffer, so every dereference is preceded by a length check.
 */
static bool nf_l4_ready(struct sk_buff *skb, unsigned int *ihl_out)
{
	struct iphdr *iph;
	unsigned int ihl, need;

	if (!pskb_may_pull(skb, sizeof(struct iphdr)))
		return false;

	iph = ip_hdr(skb);
	if (iph->version != 4 || iph->ihl < 5)
		return false;

	/* Only the first fragment carries a transport header. */
	if (ntohs(iph->frag_off) & 0x3fff)
		return false;

	ihl = iph->ihl * 4;
	need = ihl + max_t(unsigned int, sizeof(struct tcphdr),
			   sizeof(struct udphdr));
	if (!pskb_may_pull(skb, need))
		return false;

	/* pskb_may_pull() may have moved the linear area. */
	*ihl_out = ihl;
	return true;
}

static unsigned int nf_hook_in(void *priv, struct sk_buff *skb,
			       const struct nf_hook_state *state)
{
	struct iphdr *iph;
	unsigned int ihl;

	if (!skb || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;

	/*
	 * Netfilter runs for every packet; only drop traffic owned by an
	 * untrusted app.  In softirq context current is the interrupted task
	 * or ksoftirqd (uid 0), which is exactly the pass-through we want.
	 */
	if (!sg_untrusted_caller() || !sg_entry_find_pid_any(current->tgid))
		return NF_ACCEPT;

	if (!nf_l4_ready(skb, &ihl))
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (iph->protocol == IPPROTO_TCP) {
		struct tcphdr *th = (struct tcphdr *)((void *)iph + ihl);

		if (sg_port_is_suspicious(th->dest)) {
			sg_forensic_log(current->pid, "nf_hook",
					"blocked_port", ntohs(th->dest));
			return NF_DROP;
		}
	} else if (iph->protocol == IPPROTO_UDP) {
		struct udphdr *uh = (struct udphdr *)((void *)iph + ihl);

		if (sg_port_is_suspicious(uh->dest)) {
			sg_forensic_log(current->pid, "nf_hook",
					"blocked_udp_port", ntohs(uh->dest));
			return NF_DROP;
		}
	}
	return NF_ACCEPT;
}

static unsigned int nf_hook_out(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	struct iphdr *iph;
	unsigned int ihl;

	if (!skb || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;

	if (!sg_untrusted_caller() || !sg_entry_find_pid_any(current->tgid))
		return NF_ACCEPT;

	if (!nf_l4_ready(skb, &ihl))
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (iph->protocol == IPPROTO_TCP) {
		struct tcphdr *th = (struct tcphdr *)((void *)iph + ihl);

		if (sg_port_is_suspicious(th->dest) ||
		    sg_port_is_suspicious(th->source)) {
			sg_forensic_log(current->pid, "nf_hook_out",
					"blocked_port", ntohs(th->dest));
			return NF_DROP;
		}
	} else if (iph->protocol == IPPROTO_UDP) {
		struct udphdr *uh = (struct udphdr *)((void *)iph + ihl);

		if (sg_port_is_suspicious(uh->dest) ||
		    sg_port_is_suspicious(uh->source)) {
			sg_forensic_log(current->pid, "nf_hook_out",
					"blocked_udp_port", ntohs(uh->dest));
			return NF_DROP;
		}
	}
	return NF_ACCEPT;
}

/* ============================================================================
 * Installation
 * ========================================================================= */

int l5_socket_hide_init(void)
{
	if (g_syms.sys_call_table) {
#ifdef __NR_socket
		sg_install_hook("l5_socket", SG_HOOK_SYSCALL,
				(void *)(long)__NR_socket, hooked_socket,
				(void **)&orig_socket);
#endif
#ifdef __NR_connect
		sg_install_hook("l5_connect", SG_HOOK_SYSCALL,
				(void *)(long)__NR_connect, hooked_connect,
				(void **)&orig_connect);
#endif
#ifdef __NR_bind
		sg_install_hook("l5_bind", SG_HOOK_SYSCALL,
				(void *)(long)__NR_bind, hooked_bind,
				(void **)&orig_bind);
#endif
#ifdef __NR_listen
		sg_install_hook("l5_listen", SG_HOOK_SYSCALL,
				(void *)(long)__NR_listen, hooked_listen,
				(void **)&orig_listen);
#endif
#ifdef __NR_accept
		sg_install_hook("l5_accept", SG_HOOK_SYSCALL,
				(void *)(long)__NR_accept, hooked_accept,
				(void **)&orig_accept);
#endif
#ifdef __NR_accept4
		sg_install_hook("l5_accept4", SG_HOOK_SYSCALL,
				(void *)(long)__NR_accept4, hooked_accept4,
				(void **)&orig_accept4);
#endif
#ifdef __NR_sendto
		sg_install_hook("l5_sendto", SG_HOOK_SYSCALL,
				(void *)(long)__NR_sendto, hooked_sendto,
				(void **)&orig_sendto);
#endif
#ifdef __NR_recvfrom
		sg_install_hook("l5_recvfrom", SG_HOOK_SYSCALL,
				(void *)(long)__NR_recvfrom, hooked_recvfrom,
				(void **)&orig_recvfrom);
#endif
#ifdef __NR_sendmsg
		sg_install_hook("l5_sendmsg", SG_HOOK_SYSCALL,
				(void *)(long)__NR_sendmsg, hooked_sendmsg,
				(void **)&orig_sendmsg);
#endif
#ifdef __NR_recvmsg
		sg_install_hook("l5_recvmsg", SG_HOOK_SYSCALL,
				(void *)(long)__NR_recvmsg, hooked_recvmsg,
				(void **)&orig_recvmsg);
#endif
	}

	if (g_syms.unix_seq_ops)
		sg_install_hook("l5_unix_seq", SG_HOOK_FNPTR,
				&g_syms.unix_seq_ops->show, hooked_unix_seq_show,
				(void **)&orig_unix_seq_show);
	if (g_syms.tcp4_seq_ops)
		sg_install_hook("l5_tcp_seq", SG_HOOK_FNPTR,
				&g_syms.tcp4_seq_ops->show, hooked_tcp_seq_show,
				(void **)&orig_tcp_seq_show);
	if (g_syms.udp_seq_ops)
		sg_install_hook("l5_udp_seq", SG_HOOK_FNPTR,
				&g_syms.udp_seq_ops->show, hooked_udp_seq_show,
				(void **)&orig_udp_seq_show);

	g_nf_ops_in.hook = nf_hook_in;
	g_nf_ops_in.pf = NFPROTO_IPV4;
	g_nf_ops_in.hooknum = NF_INET_PRE_ROUTING;
	g_nf_ops_in.priority = NF_IP_PRI_FIRST;
	g_nf_ops_out.hook = nf_hook_out;
	g_nf_ops_out.pf = NFPROTO_IPV4;
	g_nf_ops_out.hooknum = NF_INET_POST_ROUTING;
	g_nf_ops_out.priority = NF_IP_PRI_LAST;

	nf_register_net_hook(&init_net, &g_nf_ops_in);
	nf_register_net_hook(&init_net, &g_nf_ops_out);

	sg_install_hook("l5_unix_connect", SG_HOOK_KPROBE,
			"unix_stream_connect", unix_stream_connect_pre_handler,
			NULL);
	sg_install_hook("l5_unix_sendmsg", SG_HOOK_KPROBE,
			"unix_dgram_sendmsg", unix_dgram_sendmsg_pre_handler,
			NULL);

	return 0;
}

void l5_socket_hide_exit(void)
{
	nf_unregister_net_hook(&init_net, &g_nf_ops_in);
	nf_unregister_net_hook(&init_net, &g_nf_ops_out);

	sg_uninstall_hook("l5_unix_sendmsg");
	sg_uninstall_hook("l5_unix_connect");
	sg_uninstall_hook("l5_udp_seq");
	sg_uninstall_hook("l5_tcp_seq");
	sg_uninstall_hook("l5_unix_seq");
	sg_uninstall_hook("l5_recvmsg");
	sg_uninstall_hook("l5_sendmsg");
	sg_uninstall_hook("l5_recvfrom");
	sg_uninstall_hook("l5_sendto");
	sg_uninstall_hook("l5_accept4");
	sg_uninstall_hook("l5_accept");
	sg_uninstall_hook("l5_listen");
	sg_uninstall_hook("l5_bind");
	sg_uninstall_hook("l5_connect");
	sg_uninstall_hook("l5_socket");
}
