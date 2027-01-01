// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 MediaTek Inc.
 *
 * MediaTek SSPM control interface driver
 */

#include <linux/acpi.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/version.h>

#include "sspm_ci.h"

/* MBOX */
#define MBOX_BOX(id, ofs)	(sspm_mbox_iomap + (id * 0x10000) + ofs)
#define MBOX_IN_SET(id)		(sspm_mbox_iomap + (id * 0x10000) + 0x1000)
#define MBOX_OUT_CLR(id)	(sspm_mbox_iomap + (id * 0x10000) + 0x1004)

/* SCMI */
#define SCMI_MESSAGE_HEADER_MESSAGE_ID_POS		0
#define SCMI_MESSAGE_HEADER_MESSAGE_TYPE_POS	8
#define SCMI_MESSAGE_HEADER_PROTOCOL_ID_POS		10
#define SCMI_MESSAGE_HEADER_TOKEN_POS			18

#define SCMI_NOTIFY_RECV_LEN					20
#define SCMI_PAYLOAD_OFFSET						7

#define SCMI_MESSAGE_HEADER_MESSAGE_ID_MASK \
			((0xFF) << SCMI_MESSAGE_HEADER_MESSAGE_ID_POS)
#define SCMI_MESSAGE_HEADER_MESSAGE_TYPE_MASK \
			((0x3) << SCMI_MESSAGE_HEADER_MESSAGE_TYPE_POS)
#define SCMI_MESSAGE_HEADER_PROTOCOL_ID_MASK \
			((0xFF)  << SCMI_MESSAGE_HEADER_PROTOCOL_ID_POS)
#define SCMI_MESSAGE_HEADER_TOKEN_MASK  \
			((0x3FF) << SCMI_MESSAGE_HEADER_TOKEN_POS)

/* MISC */
#define SSPM_MBOX_NUM		(2)
/* Last mailbox's doorbell words (MBOX_IN_SET/MBOX_OUT_CLR) must fit the window. */
#define SSPM_MBOX_MMIO_SPAN	(((SSPM_MBOX_NUM - 1) * 0x10000) + 0x1008)
#define SSPM_CI_SET_ID		(0)
#define SSPM_CI_GET_ID		(1)

#define SSPM_CI_MAGIC		(0x01)

/*
 * Firmware-side worst cases. These are sleeping waits (all callers are
 * process context: driver probe/remove, system and runtime PM callbacks and
 * sysfs), so the timeouts are wall-clock deadlines rather than iteration
 * counts. The values are kept at the 10 s the previous mdelay() loops
 * effectively used; lowering them is a separate, measurement-backed change.
 */
#define SSPM_CI_MBOX_FREE_TIMEOUT_US	(10 * USEC_PER_SEC)
#define SSPM_CI_MBOX_POLL_INTERVAL_US	(1000)
#define SSPM_CI_ACK_TIMEOUT_MS		(10 * MSEC_PER_SEC)

#define IRQ_NAME_LEN		(32)

enum scmi_tinysys_protocol_cmd {
	TINYSYS_COMMON_SET = 0x3,
	TINYSYS_COMMON_GET = 0x4,
	TINYSYS_POWER_STATE_NOTIFY = 0x5,
	TINYSYS_SLBC_CTRL = 0x6,
};

enum scmi_mtk_protocol {
	SCMI_PROTOCOL_TINYSYS = 0x80,
};

enum scmi_message_type {
	SCMI_MESSAGE_TYPE_COMMAND = 0,
	SCMI_MESSAGE_TYPE_DELAYED_RESPONSE = 2,
	SCMI_MESSAGE_TYPE_NOTIFICATION = 3,
};

struct scmi_tinysys_common_set_state {
	u32 reserv;
	u32 feature_id;
	u32 p1;
	u32 p2;
	u32 p3;
	u32 p4;
	u32 p5;
};

/*
 * Mailbox slot layout. This is the ARM SCMI shared-memory area
 * (struct scmi_shared_mem in drivers/firmware/arm_scmi/shmem.c), field for
 * field, so the byte offsets into a mailbox slot are:
 *
 *	0x00	reserved0
 *	0x04	channel_status	- transport ownership/free word
 *	0x08	reserved1 (u64)
 *	0x10	flags		- 0x1 is SCMI_SHMEM_FLAG_INTR_ENABLED
 *	0x14	length
 *	0x18	message_header	- token in bits 18-27
 *	0x1C	payload[0..6]	- payload[0] is the SCMI protocol status
 *
 * channel_status at +0x4 is the transport ownership word, not an SCMI protocol
 * status. Its polarity matches the ARM definition exactly: SSPM firmware uses
 * BIT(0) as CHANNEL_FREE and BIT(1) as CHANNEL_ERROR, rejects a request whose
 * BIT(0) is set ("not ownership of channel"), and sets BIT(0) again when it
 * replies. Writing 0 marks the channel busy for a request, as in
 * mainline's iowrite32(0x0, &shmem->channel_status).
 *
 * A TINYSYS SET *does* return a status, in payload[0]: firmware replies with
 * struct scmi_tinysys_common_set_p2a { int32_t status; }, SCMI_SUCCESS (0) on
 * success or a negative SCMI error (e.g. SCMI_NOT_FOUND for a feature id that
 * is unbound or out of range). This driver does not read it back yet, so
 * sspm_ci_set() returning 0 means "firmware answered", not "firmware succeeded".
 */
struct scmi_msg_t {
	u32 reserved0;
	u32 channel_status;
	u64 reserved1;
	u32 flags;
	u32 length;
	u32 message_header;
	u32 payload[7];
};

#define SCMI_MSG_CHANNEL_STATUS_OFFSET	offsetof(struct scmi_msg_t, channel_status)
#define SCMI_MSG_HEADER_OFFSET		offsetof(struct scmi_msg_t, message_header)
#define SCMI_CHANNEL_FREE		BIT(0)

struct ap_data {
	unsigned int irq_mbox[SSPM_MBOX_NUM];
	char irq_name[SSPM_MBOX_NUM][IRQ_NAME_LEN];
};

static void __iomem *sspm_mbox_iomap;

static struct ap_data apmcu = {
	.irq_mbox = {SSPM_CI_SET_ID,
				SSPM_CI_GET_ID},
	.irq_name = {"SSPM_CI_SET",
				"SSPM_CI_GET"},
};

static struct device *__dev;
static DEFINE_MUTEX(_hw_rsc);

enum sspm_ack_state {
	SSPM_ACK_IDLE,
	SSPM_ACK_WAITING,
	SSPM_ACK_ABANDONED,
};

/*
 * _hw_rsc serialises callers. _hw_ack_lock protects the outstanding token,
 * state, slot publication and IRQ consumption. A caller timing out does not
 * cancel firmware: retain its token and reserve the slot until its reply is
 * consumed. Only then may another caller overwrite the shared header.
 *
 * The slot-free poll observes state with READ_ONCE(); all transitions use
 * WRITE_ONCE(). Do not reset this state merely on driver unbind/rebind: that
 * does not cancel an outstanding firmware transaction either.
 */
static DECLARE_COMPLETION(_hw_ack_done);
static DEFINE_SPINLOCK(_hw_ack_lock);
static u32 _hw_ack_token;
static enum sspm_ack_state _hw_ack_state;
static ktime_t _hw_abandon_time;	/* boottime when the slot became ABANDONED */
static bool _hw_abandon_logged;		/* the -EBUSY error for it was printed */

/*
 * Per-transaction sequence number placed in the SCMI message header token
 * field. Incremented under _hw_rsc for every sspm_ci_set() so consecutive
 * transactions carry distinct tokens (a hardcoded 0 made all messages
 * indistinguishable). Packed as a u8 into the header token field; wraps
 * naturally.
 */
static u8 _scmi_token;

static void sspm_ci_clear_globals(void *data)
{
	mutex_lock(&_hw_rsc);
	sspm_mbox_iomap = NULL;
	__dev = NULL;
	mutex_unlock(&_hw_rsc);
}

static ssize_t sspm_alive_show(struct device *kobj,
	struct device_attribute *attr, char *buf)
{
	int ret;

	ret = sspm_ci_set(7,
		0xDEAD, 0, 0, 0, 0);

	return snprintf(buf, PAGE_SIZE, "%s\n",	ret ? "Dead" : "Alive");
}
DEVICE_ATTR_RO(sspm_alive);

static uint32_t pack_message_header(u8 message_id, u8 message_type, u8 protocol_id, u8 token)
{
	return ((((message_id) << SCMI_MESSAGE_HEADER_MESSAGE_ID_POS) &
		SCMI_MESSAGE_HEADER_MESSAGE_ID_MASK) |
		(((message_type) << SCMI_MESSAGE_HEADER_MESSAGE_TYPE_POS) &
			SCMI_MESSAGE_HEADER_MESSAGE_TYPE_MASK) |
		(((protocol_id) << SCMI_MESSAGE_HEADER_PROTOCOL_ID_POS) &
			SCMI_MESSAGE_HEADER_PROTOCOL_ID_MASK) |
		(((token) << SCMI_MESSAGE_HEADER_TOKEN_POS) &
			SCMI_MESSAGE_HEADER_TOKEN_MASK));
}

static u32 scmi_header_token(u32 message_header)
{
	return (message_header & SCMI_MESSAGE_HEADER_TOKEN_MASK) >>
	       SCMI_MESSAGE_HEADER_TOKEN_POS;
}

/*
 * Return true once the SET slot is IDLE. While it is ABANDONED, also look for
 * the late reply in the slot itself: firmware has released it (FREE set) with
 * the abandoned token in the header. Consume it exactly as _mbox_handler_()
 * would, so a reply whose interrupt was lost does not keep the channel
 * reserved until reboot.
 */
static bool sspm_ci_slot_idle(struct device *dev)
{
	unsigned long flags;
	bool reclaimed = false;
	bool idle;
	u32 token = 0;

	if (READ_ONCE(_hw_ack_state) == SSPM_ACK_IDLE)
		return true;

	spin_lock_irqsave(&_hw_ack_lock, flags);
	if (_hw_ack_state == SSPM_ACK_ABANDONED &&
	    (readl(MBOX_BOX(SSPM_CI_SET_ID, SCMI_MSG_CHANNEL_STATUS_OFFSET)) &
	     SCMI_CHANNEL_FREE)) {
		token = scmi_header_token(readl(MBOX_BOX(SSPM_CI_SET_ID,
							 SCMI_MSG_HEADER_OFFSET)));
		if (token == _hw_ack_token) {
			writel(SSPM_CI_MAGIC,
			       (void __iomem *)MBOX_OUT_CLR(SSPM_CI_SET_ID));
			writel(0, MBOX_BOX(SSPM_CI_SET_ID,
					   SCMI_MSG_CHANNEL_STATUS_OFFSET));
			WRITE_ONCE(_hw_ack_state, SSPM_ACK_IDLE);
			reclaimed = true;
		}
	}
	idle = _hw_ack_state == SSPM_ACK_IDLE;
	spin_unlock_irqrestore(&_hw_ack_lock, flags);

	if (reclaimed)
		dev_warn(dev, "consumed late reply for abandoned token %u while waiting for the slot\n",
			 token);
	return idle;
}

/**
 * sspm_ci_set() - send one TINYSYS SET command to the SSPM and wait for its ack
 * @feature_id: firmware feature the command addresses
 * @p1: first payload word (typically the device id)
 * @p2: second payload word (typically the composite action word)
 * @p3: third payload word
 * @p4: fourth payload word
 * @p5: fifth payload word
 *
 * Return:
 * * 0 - the firmware acknowledged the command. This is a transport-level
 *   reply; the SCMI status in payload[0] is not read back.
 * * -ENODEV - the mailbox is not mapped (no SSPM on this platform).
 * * -EBUSY - nothing was sent: the mailbox never became free, or the slot is
 *   still reserved by an earlier command that timed out. The caller's power
 *   state is unchanged and it may retry or keep its current state.
 * * -ETIMEDOUT - the command WAS written and the doorbell rung, but no ack
 *   arrived in time; the firmware may still complete it, so the outcome is
 *   unknown. The slot stays reserved until that late reply is consumed, by
 *   the interrupt handler or by the slot-free poll below if that interrupt
 *   was lost. No reply at all means no further submissions until transport
 *   recovery guarantees that the old command cannot reply.
 */
int sspm_ci_set(u32 feature_id,
	u32 p1, u32 p2, u32 p3, u32 p4, u32 p5)
{
	struct scmi_msg_t scmi_tx = {};
	u8 protocol_id, message_type;
	u8 token, message_id;
	u32 message_header;
	unsigned long flags;
	bool idle;
	struct device *dev;
	int ret;
	u32 val;

	if (!sspm_mbox_iomap)
		return -ENODEV;

	scmi_tx.payload[0] = 0;
	scmi_tx.payload[1] = feature_id;
	scmi_tx.payload[2] = p1;
	scmi_tx.payload[3] = p2;
	scmi_tx.payload[4] = p3;
	scmi_tx.payload[5] = p4;
	scmi_tx.payload[6] = p5;
	scmi_tx.length = sizeof(struct scmi_tinysys_common_set_state) + sizeof(message_header);
	message_id = TINYSYS_COMMON_SET;
	protocol_id = SCMI_PROTOCOL_TINYSYS;
	message_type = SCMI_MESSAGE_TYPE_COMMAND;
	scmi_tx.channel_status = 0;
	scmi_tx.flags = 0x1;

	mutex_lock(&_hw_rsc);

	if (!sspm_mbox_iomap) {
		mutex_unlock(&_hw_rsc);
		return -ENODEV;
	}

	/*
	 * Snapshot the device under the mutex: sspm_ci_clear_globals() NULLs
	 * __dev under the same lock, and the error paths below log after
	 * dropping it.
	 */
	dev = __dev;

	/* Never overwrite a response whose interrupt has not been consumed. */
	ret = read_poll_timeout(sspm_ci_slot_idle, idle, idle,
				SSPM_CI_MBOX_POLL_INTERVAL_US,
				SSPM_CI_ACK_TIMEOUT_MS * USEC_PER_MSEC, false, dev);
	if (ret) {
		bool first = false;
		u32 abandoned;
		s64 age_ms;

		/*
		 * Log the stuck slot once at error level, with enough to
		 * diagnose it; every caller until recovery gets the same -EBUSY.
		 */
		spin_lock_irqsave(&_hw_ack_lock, flags);
		if (_hw_ack_state == SSPM_ACK_ABANDONED && !_hw_abandon_logged) {
			_hw_abandon_logged = true;
			first = true;
		}
		abandoned = _hw_ack_token;
		age_ms = ktime_ms_delta(ktime_get_boottime(), _hw_abandon_time);
		spin_unlock_irqrestore(&_hw_ack_lock, flags);
		if (first)
			dev_err(dev, "scmi slot still reserved by abandoned token %u (abandoned %lld ms ago), nothing sent\n",
				abandoned, age_ms);
		else
			dev_dbg(dev, "scmi slot still reserved, nothing sent\n");
		mutex_unlock(&_hw_rsc);
		return -EBUSY;
	}

	/*
	 * Assign a fresh sequence token per transaction (under _hw_rsc so the
	 * counter is not raced). Distinct tokens let firmware/response tracing
	 * tell consecutive commands apart; the previous hardcoded 0 did not.
	 */
	token = _scmi_token++;
	message_header = pack_message_header(message_id, message_type,
					     protocol_id, token);
	scmi_tx.message_header = message_header;

	/*
	 * IDLE means the previous response was consumed. Also wait for the
	 * request doorbell to clear before publishing the next command.
	 */
	ret = readl_poll_timeout(MBOX_IN_SET(SSPM_CI_SET_ID), val, !val,
				 SSPM_CI_MBOX_POLL_INTERVAL_US,
				 SSPM_CI_MBOX_FREE_TIMEOUT_US);
	if (ret) {
		mutex_unlock(&_hw_rsc);
		dev_err(dev, "scmi mailbox not free, nothing sent\n");
		return -EBUSY;
	}

	/*
	 * Publish the entire request and arm it atomically against the handler.
	 * Reinitialising under this lock also excludes any previous complete().
	 * The only sleeping waits are outside this critical section.
	 */
	spin_lock_irqsave(&_hw_ack_lock, flags);
	reinit_completion(&_hw_ack_done);
	memcpy_toio(MBOX_BOX(SSPM_CI_SET_ID, 0x0), &scmi_tx, sizeof(scmi_tx));
	_hw_ack_token = scmi_header_token(message_header);
	WRITE_ONCE(_hw_ack_state, SSPM_ACK_WAITING);
	writel(SSPM_CI_MAGIC, (void __iomem *)MBOX_IN_SET(SSPM_CI_SET_ID));
	spin_unlock_irqrestore(&_hw_ack_lock, flags);

	/*
	 * Wait for the sspm-side ack. The mbox IRQs are requested
	 * IRQF_NO_SUSPEND, so the ack still arrives during the _noirq PM phase
	 * (which suspends device IRQs, not CPU interrupts, and runs on the PM
	 * work thread with preemption and timekeeping alive). Waiting on the
	 * actual interrupt also removes the old loop's 1 ms granularity from
	 * every fast transaction.
	 */
	if (!wait_for_completion_timeout(&_hw_ack_done,
					 msecs_to_jiffies(SSPM_CI_ACK_TIMEOUT_MS))) {
		/*
		 * Keep ownership and the token after timeout. If the handler won
		 * the race after the wait expired, it has already set IDLE and
		 * completed this request; do not leave the channel abandoned.
		 */
		spin_lock_irqsave(&_hw_ack_lock, flags);
		ret = 0;
		if (_hw_ack_state == SSPM_ACK_WAITING) {
			WRITE_ONCE(_hw_ack_state, SSPM_ACK_ABANDONED);
			_hw_abandon_time = ktime_get_boottime();
			_hw_abandon_logged = false;
			ret = -ETIMEDOUT;
		}
		spin_unlock_irqrestore(&_hw_ack_lock, flags);
		if (ret) {
			dev_err(dev, "scmi ack timeout (token %u), slot reserved\n",
				scmi_header_token(message_header));
			mutex_unlock(&_hw_rsc);
			return ret;
		}
	}

	mutex_unlock(&_hw_rsc);

	dev_dbg(dev, "[%s] fid:%u p1:%u p2:%u p3:%u p4:%u p5:%u\n",
		__func__, feature_id, p1, p2, p3, p4, p5);
	return 0;
}
EXPORT_SYMBOL(sspm_ci_set);

/*
 * sspm_ci_available() - whether the SSPM mailbox is bound
 *
 * False until sspm_ci_probe() has mapped the mailbox, and on platforms whose
 * firmware does not describe an SSPM device at all. Lets Power Wrap
 * consumers tell "no transport" apart from a rejected command.
 */
bool sspm_ci_available(void)
{
	return READ_ONCE(sspm_mbox_iomap) != NULL;
}
EXPORT_SYMBOL_GPL(sspm_ci_available);

static irqreturn_t _mbox_handler_(int irq, void *data)
{
	unsigned int id = *((unsigned int *)data);
	u32 status, token, expected;
	enum sspm_ack_state state;

	/* GET notifications cannot release the SET slot or complete its wait. */
	if (id != SSPM_CI_SET_ID) {
		writel(SSPM_CI_MAGIC, (void __iomem *)MBOX_OUT_CLR(id));
		writel(0, MBOX_BOX(id, SCMI_MSG_CHANNEL_STATUS_OFFSET));
		return IRQ_HANDLED;
	}

	spin_lock(&_hw_ack_lock);
	/*
	 * Clear the interrupt before checking ownership. If a stale interrupt
	 * races a new response, the subsequent status read either observes
	 * that response or firmware raises another interrupt after this clear.
	 * Clearing after a busy-status read could lose that new interrupt.
	 *
	 * The slot stays reserved until we consume the response below, so
	 * acknowledging the interrupt cannot let a sender overwrite its header.
	 */
	writel(SSPM_CI_MAGIC, (void __iomem *)MBOX_OUT_CLR(id));
	status = readl(MBOX_BOX(id, SCMI_MSG_CHANNEL_STATUS_OFFSET));
	if (!(status & SCMI_CHANNEL_FREE)) {
		spin_unlock(&_hw_ack_lock);
		dev_warn_ratelimited(__dev, "ignoring SET irq while channel busy\n");
		return IRQ_HANDLED;
	}

	/* A request carries the same token; accept only a released response. */
	token = scmi_header_token(readl(MBOX_BOX(id, SCMI_MSG_HEADER_OFFSET)));
	expected = _hw_ack_token;
	state = _hw_ack_state;
	if (state != SSPM_ACK_IDLE && token == expected) {
		writel(0, MBOX_BOX(id, SCMI_MSG_CHANNEL_STATUS_OFFSET));
		WRITE_ONCE(_hw_ack_state, SSPM_ACK_IDLE);
		/* An abandoned caller must not leave a completion for the next. */
		if (state == SSPM_ACK_WAITING)
			complete(&_hw_ack_done);
		spin_unlock(&_hw_ack_lock);
		return IRQ_HANDLED;
	}
	spin_unlock(&_hw_ack_lock);

	/* An unrelated response cannot release the outstanding transaction. */
	dev_warn_ratelimited(__dev,
			     "dropping unmatched SET ack: token %u (expected %u)\n",
			     token, expected);
	return IRQ_HANDLED;
}

static int sspm_ci_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	void __iomem *base;
	int id = 0, irq = 0, ret = 0;
	struct ap_data *data = &apmcu;
	struct resource *res;

	/*
	 * Use devm_ioremap() rather than devm_platform_ioremap_resource():
	 * the latter reserves the region via request_mem_region(), which fails
	 * with -EBUSY here because the ACPI core has already claimed the _CRS
	 * memory resource (see /proc/iomem "NVDA8400:00"). devm_ioremap() maps
	 * without exclusive reservation while still being devres-managed.
	 */
	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res)
		return -ENODEV;
	if (resource_size(res) < SSPM_MBOX_MMIO_SPAN)
		return dev_err_probe(dev, -EINVAL,
				     "mailbox window too small (%pa, need %#x)\n",
				     &res->end, SSPM_MBOX_MMIO_SPAN);
	base = devm_ioremap(dev, res->start, resource_size(res));
	if (!base)
		return -ENOMEM;

	/*
	 * The mailbox state is a single instance by design (one SSPM per
	 * SoC); refuse a second matching device instead of letting it take
	 * over the mapping while the first one's interrupts are live.
	 */
	mutex_lock(&_hw_rsc);
	if (sspm_mbox_iomap) {
		mutex_unlock(&_hw_rsc);
		return dev_err_probe(dev, -EBUSY,
				     "SSPM mailbox already bound to %s\n",
				     dev_name(__dev));
	}
	sspm_mbox_iomap = base;
	__dev = dev;
	mutex_unlock(&_hw_rsc);

	ret = devm_add_action_or_reset(dev, sspm_ci_clear_globals, NULL);
	if (ret)
		return ret;

	for (id = 0; id < SSPM_MBOX_NUM; id++) {
		/* Get mbox device information. */
		irq = platform_get_irq(pdev, data->irq_mbox[id]);
		if (irq < 0) {
			dev_err(dev, "platform_get_irq(%d) fail.\n", id);
			return irq;
		}

		/* Register mbox handler. */
		ret = devm_request_irq(dev, irq, _mbox_handler_,
			IRQF_TRIGGER_NONE | IRQF_NO_SUSPEND, data->irq_name[id],
			&data->irq_mbox[id]);
		if (ret) {
			dev_err(dev, "request_irq(%s) fail=%d.\n", data->irq_name[id], ret);
			return ret;
		}
		dev_info(dev, "%s IRQ = %d.\n", data->irq_name[id], irq);
	}

	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static void sspm_ci_remove(struct platform_device *pdev)
#else
static int sspm_ci_remove(struct platform_device *pdev)
#endif
{
	/*
	 * Resources are devm-managed. Probe registration order makes teardown:
	 * IRQs -> clear globals -> unmap MMIO.
	 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 14, 0)
	return 0;
#endif
}

static const struct acpi_device_id sspm_ci_acpi_match[] = {
	{"MTKW8400", 0, 0, 0},
	{"NVDA8400", 0, 0, 0},
	{},
};
MODULE_DEVICE_TABLE(acpi, sspm_ci_acpi_match);

static struct platform_driver sspm_ci_driver = {
	.probe = sspm_ci_probe,
	.remove = sspm_ci_remove,
	.driver = {
		.name = "SSPM_CI",
		.acpi_match_table = ACPI_PTR(sspm_ci_acpi_match),
	},
};

static int __init sspm_ci_init(void)
{
	return platform_driver_register(&sspm_ci_driver);
}

subsys_initcall(sspm_ci_init);

MODULE_DESCRIPTION("MediaTek SSPM control interface driver");
MODULE_LICENSE("GPL");
