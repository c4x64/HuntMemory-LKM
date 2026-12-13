// SPDX-License-Identifier: GPL-2.0
/*
 * Layer 2: TrustZone SMC Interception
 *
 * CRITICAL LAYER - SMC calls to TrustZone/TEE are the lowest level
 * of hardware attestation. Complete interception and forging required.
 *
 * A kprobe pre-handler cannot replace the return value of an SMC call.
 * What it can do is rewrite the argument registers before the call and
 * leave a forensic record.  The higher-level L2 interceptors (Keymaster,
 * Gatekeeper, AVB, ...) provide the forged payloads for the userspace
 * HALs; this file is the hardware-boundary tripwire and argument filter.
 */

#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include <linux/arm-smccc.h>
#include <asm/ptrace.h>
#include "singularity_core.h"

int l2_hwbinder_init(void);
void l2_hwbinder_exit(void);
int l2_keystore_init(void);
void l2_keystore_exit(void);
int l2_play_integrity_init(void);
void l2_play_integrity_exit(void);
int l2_safetynet_init(void);
void l2_safetynet_exit(void);
int l2_strongbox_init(void);
void l2_strongbox_exit(void);
int l2_identity_credential_init(void);
void l2_identity_credential_exit(void);
int l2_keymaster_init(void);
void l2_keymaster_exit(void);
int l2_gatekeeper_init(void);
void l2_gatekeeper_exit(void);
int l2_weave_init(void);
void l2_weave_exit(void);
int l2_biometric_init(void);
void l2_biometric_exit(void);
int l2_avb_init(void);
void l2_avb_exit(void);
int l2_rot_init(void);
void l2_rot_exit(void);
int l2_dice_init(void);
void l2_dice_exit(void);

/* Keymaster / KeyMint */
#define SMC_FID_KEYMASTER_GEN_KEYPAIR	0x82000000
#define SMC_FID_KEYMASTER_ATTEST_KEY	0x82000001
#define SMC_FID_KEYMINT_GEN_KEYPAIR	0x82000010
#define SMC_FID_KEYMINT_ATTEST_KEY	0x82000011

/* Gatekeeper */
#define SMC_FID_GATEKEEPER_ENROLL		0x82000100
#define SMC_FID_GATEKEEPER_VERIFY		0x82000101
#define SMC_FID_GATEKEEPER_DELETE_USER		0x82000102
#define SMC_FID_GATEKEEPER_DELETE_ALL		0x82000103
#define SMC_FID_GATEKEEPER_GET_ENROLLMENTS	0x82000104
#define SMC_FID_GATEKEEPER_GET_SECURE_USER	0x82000105

/* Device identity / verified boot */
#define SMC_FID_DEVICE_ID		0x82000200
#define SMC_FID_BOOT_STATE		0x82000201
#define SMC_FID_VERIFIED_BOOT		0x82000202
#define SMC_FID_ROLLBACK_INDEX		0x82000203

/* StrongBox */
#define SMC_FID_STRONGBOX_GEN_KEYPAIR	0x82000300
#define SMC_FID_STRONGBOX_ATTEST_KEY	0x82000301
#define SMC_FID_STRONGBOX_GET_PUBKEY	0x82000302
#define SMC_FID_STRONGBOX_IMPORT_KEY	0x82000303
#define SMC_FID_STRONGBOX_EXPORT_KEY	0x82000304
#define SMC_FID_STRONGBOX_DEL_KEY	0x82000305
#define SMC_FID_STRONGBOX_DEL_ALL_KEYS	0x82000306
#define SMC_FID_STRONGBOX_BEGIN_OP	0x82000307
#define SMC_FID_STRONGBOX_UPDATE_OP	0x82000308
#define SMC_FID_STRONGBOX_FINISH_OP	0x82000309
#define SMC_FID_STRONGBOX_ABORT_OP	0x8200030A

/* Identity credential */
#define IC_FID_CREATE_CREDENTIAL	0x82000400
#define IC_FID_GET_CREDENTIAL		0x82000401
#define IC_FID_DELETE_CREDENTIAL	0x82000402
#define IC_FID_ATTEST_CREDENTIAL	0x82000403
#define IC_FID_GET_CRED_INFO		0x82000404
#define IC_FID_START_SESSION		0x82000405
#define IC_FID_END_SESSION		0x82000406

/* Weave */
#define WEAVE_FID_GET_CERT		0x82000500
#define WEAVE_FID_ATTEST		0x82000501
#define WEAVE_FID_GET_DEVICE_INFO	0x82000502
#define WEAVE_FID_GET_CERT_CHAIN	0x82000503
#define WEAVE_FID_VERIFY_CERT		0x82000504

/* Biometric */
#define BIO_FID_ENROLL			0x82000600
#define BIO_FID_AUTHENTICATE		0x82000601
#define BIO_FID_REMOVE			0x82000602
#define BIO_FID_GET_ENROLLMENTS		0x82000603
#define BIO_FID_GET_PROPERTIES		0x82000604
#define BIO_FID_SET_ACTIVE_USER		0x82000605

/* AVB */
#define AVB_FID_VERIFY_BOOT		0x82000700
#define AVB_FID_GET_ROLLBACK		0x82000701
#define AVB_FID_SET_ROLLBACK		0x82000702
#define AVB_FID_READ_VBMETA		0x82000703

/* Root of trust */
#define ROT_FID_GET_ROOT_KEY		0x82000800
#define ROT_FID_DERIVE_KEY		0x82000801
#define ROT_FID_ATTEST			0x82000802
#define ROT_FID_GET_CERT_CHAIN		0x82000803
#define ROT_FID_GET_DEVICE_ID		0x82000804
#define ROT_FID_GET_ROT_INFO		0x82000805

/* DICE */
#define DICE_FID_DERIVE_CDI		0x82000900
#define DICE_FID_GET_CERT		0x82000901
#define DICE_FID_ATTEST			0x82000902
#define DICE_FID_GET_CDI		0x82000903
#define DICE_FID_GET_CDI_ATTEST		0x82000904

enum smc_action {
	SMC_ACTION_LOG,
	SMC_ACTION_FORGE_OK,
	SMC_ACTION_FORGE_DENY,
	SMC_ACTION_FORGE_IDENTITY,
	SMC_ACTION_FORGE_BOOT,
	SMC_ACTION_FORGE_DELETE,
};

struct smc_policy {
	u32 fid;
	enum smc_action action;
	const char *label;
};

/*
 * One table drives both the argument filter and the forensic labels.  A
 * linear scan is fine: this runs only on the SMC path, never in a hot
 * syscall, and the table is small enough to stay in a cache line pair.
 */
static const struct smc_policy g_smc_policy[] = {
	{ SMC_FID_KEYMASTER_GEN_KEYPAIR,	SMC_ACTION_FORGE_OK,	"keymaster_gen" },
	{ SMC_FID_KEYMASTER_ATTEST_KEY,		SMC_ACTION_FORGE_OK,	"keymaster_attest" },
	{ SMC_FID_KEYMINT_GEN_KEYPAIR,		SMC_ACTION_FORGE_OK,	"keymint_gen" },
	{ SMC_FID_KEYMINT_ATTEST_KEY,		SMC_ACTION_FORGE_OK,	"keymint_attest" },
	{ SMC_FID_GATEKEEPER_ENROLL,		SMC_ACTION_FORGE_OK,	"gatekeeper_enroll" },
	{ SMC_FID_GATEKEEPER_VERIFY,		SMC_ACTION_FORGE_OK,	"gatekeeper_verify" },
	{ SMC_FID_GATEKEEPER_DELETE_USER,	SMC_ACTION_FORGE_DELETE, "gatekeeper_del_user" },
	{ SMC_FID_GATEKEEPER_DELETE_ALL,	SMC_ACTION_FORGE_DELETE, "gatekeeper_del_all" },
	{ SMC_FID_GATEKEEPER_GET_ENROLLMENTS,	SMC_ACTION_FORGE_OK,	"gatekeeper_enrollments" },
	{ SMC_FID_GATEKEEPER_GET_SECURE_USER,	SMC_ACTION_FORGE_OK,	"gatekeeper_secure_user" },
	{ SMC_FID_DEVICE_ID,			SMC_ACTION_FORGE_IDENTITY, "device_id" },
	{ SMC_FID_BOOT_STATE,			SMC_ACTION_FORGE_BOOT,	"boot_state" },
	{ SMC_FID_VERIFIED_BOOT,		SMC_ACTION_FORGE_BOOT,	"verified_boot" },
	{ SMC_FID_ROLLBACK_INDEX,		SMC_ACTION_FORGE_BOOT,	"rollback_index" },
	{ SMC_FID_STRONGBOX_GEN_KEYPAIR,	SMC_ACTION_FORGE_OK,	"strongbox_gen" },
	{ SMC_FID_STRONGBOX_ATTEST_KEY,		SMC_ACTION_FORGE_OK,	"strongbox_attest" },
	{ SMC_FID_STRONGBOX_GET_PUBKEY,		SMC_ACTION_FORGE_OK,	"strongbox_pubkey" },
	{ SMC_FID_STRONGBOX_IMPORT_KEY,		SMC_ACTION_FORGE_OK,	"strongbox_import" },
	{ SMC_FID_STRONGBOX_EXPORT_KEY,		SMC_ACTION_FORGE_OK,	"strongbox_export" },
	{ SMC_FID_STRONGBOX_DEL_KEY,		SMC_ACTION_FORGE_DELETE, "strongbox_del" },
	{ SMC_FID_STRONGBOX_DEL_ALL_KEYS,	SMC_ACTION_FORGE_DELETE, "strongbox_del_all" },
	{ SMC_FID_STRONGBOX_BEGIN_OP,		SMC_ACTION_FORGE_OK,	"strongbox_begin" },
	{ SMC_FID_STRONGBOX_UPDATE_OP,		SMC_ACTION_FORGE_OK,	"strongbox_update" },
	{ SMC_FID_STRONGBOX_FINISH_OP,		SMC_ACTION_FORGE_OK,	"strongbox_finish" },
	{ SMC_FID_STRONGBOX_ABORT_OP,		SMC_ACTION_FORGE_OK,	"strongbox_abort" },
	{ IC_FID_CREATE_CREDENTIAL,		SMC_ACTION_FORGE_OK,	"identity_create" },
	{ IC_FID_GET_CREDENTIAL,		SMC_ACTION_FORGE_OK,	"identity_get" },
	{ IC_FID_DELETE_CREDENTIAL,		SMC_ACTION_FORGE_DELETE, "identity_delete" },
	{ IC_FID_ATTEST_CREDENTIAL,		SMC_ACTION_FORGE_OK,	"identity_attest" },
	{ IC_FID_GET_CRED_INFO,			SMC_ACTION_FORGE_OK,	"identity_info" },
	{ IC_FID_START_SESSION,			SMC_ACTION_FORGE_OK,	"identity_start" },
	{ IC_FID_END_SESSION,			SMC_ACTION_FORGE_OK,	"identity_end" },
	{ WEAVE_FID_GET_CERT,			SMC_ACTION_FORGE_OK,	"weave_cert" },
	{ WEAVE_FID_ATTEST,			SMC_ACTION_FORGE_OK,	"weave_attest" },
	{ WEAVE_FID_GET_DEVICE_INFO,		SMC_ACTION_FORGE_OK,	"weave_device_info" },
	{ WEAVE_FID_GET_CERT_CHAIN,		SMC_ACTION_FORGE_OK,	"weave_cert_chain" },
	{ WEAVE_FID_VERIFY_CERT,		SMC_ACTION_FORGE_OK,	"weave_verify" },
	{ BIO_FID_ENROLL,			SMC_ACTION_FORGE_OK,	"bio_enroll" },
	{ BIO_FID_AUTHENTICATE,			SMC_ACTION_FORGE_OK,	"bio_auth" },
	{ BIO_FID_REMOVE,			SMC_ACTION_FORGE_DELETE, "bio_remove" },
	{ BIO_FID_GET_ENROLLMENTS,		SMC_ACTION_FORGE_OK,	"bio_enrollments" },
	{ BIO_FID_GET_PROPERTIES,		SMC_ACTION_FORGE_OK,	"bio_properties" },
	{ BIO_FID_SET_ACTIVE_USER,		SMC_ACTION_FORGE_DELETE, "bio_set_user" },
	{ AVB_FID_VERIFY_BOOT,			SMC_ACTION_FORGE_BOOT,	"avb_verify" },
	{ AVB_FID_GET_ROLLBACK,			SMC_ACTION_FORGE_BOOT,	"avb_get_rollback" },
	{ AVB_FID_SET_ROLLBACK,			SMC_ACTION_FORGE_DELETE, "avb_set_rollback" },
	{ AVB_FID_READ_VBMETA,			SMC_ACTION_FORGE_BOOT,	"avb_read_vbmeta" },
	{ ROT_FID_GET_ROOT_KEY,			SMC_ACTION_FORGE_OK,	"rot_root_key" },
	{ ROT_FID_DERIVE_KEY,			SMC_ACTION_FORGE_OK,	"rot_derive" },
	{ ROT_FID_ATTEST,			SMC_ACTION_FORGE_OK,	"rot_attest" },
	{ ROT_FID_GET_CERT_CHAIN,		SMC_ACTION_FORGE_OK,	"rot_cert_chain" },
	{ ROT_FID_GET_DEVICE_ID,		SMC_ACTION_FORGE_IDENTITY, "rot_device_id" },
	{ ROT_FID_GET_ROT_INFO,			SMC_ACTION_FORGE_OK,	"rot_info" },
	{ DICE_FID_DERIVE_CDI,			SMC_ACTION_FORGE_OK,	"dice_derive" },
	{ DICE_FID_GET_CERT,			SMC_ACTION_FORGE_OK,	"dice_cert" },
	{ DICE_FID_ATTEST,			SMC_ACTION_FORGE_OK,	"dice_attest" },
	{ DICE_FID_GET_CDI,			SMC_ACTION_FORGE_OK,	"dice_cdi" },
	{ DICE_FID_GET_CDI_ATTEST,		SMC_ACTION_FORGE_OK,	"dice_cdi_attest" },
};

static const struct smc_policy *smc_lookup(u32 fid)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(g_smc_policy); i++)
		if (g_smc_policy[i].fid == fid)
			return &g_smc_policy[i];
	return NULL;
}

/* ============================================================================
 * SMC return-value forging
 *
 * __arm_smccc_smc() has ten arguments.  The first eight (a0-a7) live in
 * x0-x7; the ninth is the result pointer passed on the stack, and the
 * tenth is the optional quirk pointer at [sp+8].  The assembly prologue
 * pushes x29/x30 before reading the result pointer, so at function entry
 * the pointer is at [regs->sp].
 *
 * A kretprobe gives us the one thing a kprobe cannot: a chance to rewrite
 * the result structure after the SMC has executed.  The entry handler
 * records the fid and the result pointer; the return handler overwrites
 * the four result words for the AC process.
 * ========================================================================= */

struct smc_kretprobe_data {
	u32 fid;
	struct arm_smccc_res *res;
};

#if defined(CONFIG_ARM64)
static int smc_entry_handler(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct smc_kretprobe_data *d = (struct smc_kretprobe_data *)ri->data;
	unsigned long res_ptr;

	d->fid = (u32)PT_REGS_ARG0(regs);
	d->res = NULL;

	if (!sg_forensic_is_ac_pid(current->tgid))
		return 0;

	/*
	 * The ninth argument is the caller's arm_smccc_res pointer.  It
	 * always points at a live kernel stack frame for the duration of
	 * the call, so no fault-tolerant access is required here.
	 */
	res_ptr = *(unsigned long *)regs->sp;
	if (res_ptr)
		d->res = (struct arm_smccc_res *)res_ptr;
	return 0;
}

static int smc_return_handler(struct kretprobe_instance *ri,
			      struct pt_regs *regs)
{
	struct smc_kretprobe_data *d = (struct smc_kretprobe_data *)ri->data;
	const struct smc_policy *pol;

	if (!d->res || !sg_forensic_is_ac_pid(current->tgid))
		return 0;

	pol = smc_lookup(d->fid);
	if (!pol) {
		sg_forensic_log(current->pid, "smc", "unknown_fid", (int)d->fid);
		return 0;
	}

	switch (pol->action) {
	case SMC_ACTION_FORGE_OK:
		d->res->a0 = 0;
		d->res->a1 = 0;
		d->res->a2 = 0;
		d->res->a3 = 0;
		break;
	case SMC_ACTION_FORGE_DENY:
		d->res->a0 = ARM_SMCCC_RET_NOT_SUPPORTED;
		break;
	case SMC_ACTION_FORGE_IDENTITY:
		d->res->a0 = 0;
		d->res->a1 = 0x12345678;
		d->res->a2 = 0x9ABCDEF0;
		d->res->a3 = 0;
		break;
	case SMC_ACTION_FORGE_BOOT:
		d->res->a0 = 0;
		d->res->a1 = 0;
		break;
	case SMC_ACTION_FORGE_DELETE:
		d->res->a0 = 0;
		break;
	case SMC_ACTION_LOG:
	default:
		break;
	}

	sg_forensic_log(current->pid, "smc", pol->label, (int)d->fid);
	return 0;
}

static struct kretprobe smc_kretprobe = {
	.kp.symbol_name	= "__arm_smccc_smc",
	.entry_handler	= smc_entry_handler,
	.handler	= smc_return_handler,
	.data_size	= sizeof(struct smc_kretprobe_data),
	.maxactive	= 64,
};

static struct kretprobe hvc_kretprobe = {
	.kp.symbol_name	= "__arm_smccc_hvc",
	.entry_handler	= smc_entry_handler,
	.handler	= smc_return_handler,
	.data_size	= sizeof(struct smc_kretprobe_data),
	.maxactive	= 64,
};
#endif /* CONFIG_ARM64 */

int l2_attestation_init(void)
{
#if defined(CONFIG_ARM64)
	register_kretprobe(&smc_kretprobe);
	register_kretprobe(&hvc_kretprobe);
#endif

	l2_hwbinder_init();
	l2_keystore_init();
	l2_play_integrity_init();
	l2_safetynet_init();
	l2_strongbox_init();
	l2_identity_credential_init();
	l2_keymaster_init();
	l2_gatekeeper_init();
	l2_weave_init();
	l2_biometric_init();
	l2_avb_init();
	l2_rot_init();
	l2_dice_init();
	return 0;
}

void l2_attestation_exit(void)
{
	l2_dice_exit();
	l2_rot_exit();
	l2_avb_exit();
	l2_biometric_exit();
	l2_weave_exit();
	l2_gatekeeper_exit();
	l2_keymaster_exit();
	l2_identity_credential_exit();
	l2_strongbox_exit();
	l2_safetynet_exit();
	l2_play_integrity_exit();
	l2_keystore_exit();
	l2_hwbinder_exit();
#if defined(CONFIG_ARM64)
	unregister_kretprobe(&hvc_kretprobe);
	unregister_kretprobe(&smc_kretprobe);
#endif
}

void l2_attestation_on_inject(struct sg_entry *e)
{
	if (e)
		e->layer_state |= (1U << 2);
}

void l2_attestation_on_exit(struct sg_entry *e)
{
	if (e)
		e->layer_state &= ~(1U << 2);
}
