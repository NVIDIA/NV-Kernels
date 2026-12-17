// SPDX-License-Identifier: LGPL-2.1+

#include <linux/cleanup.h>
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqdesc.h>
#include <linux/irqdomain.h>
#include <linux/nodemask.h>
#include <kunit/test.h>

#include "internals.h"

static irqreturn_t noop_handler(int irq, void *data)
{
	return IRQ_HANDLED;
}

static void noop(struct irq_data *data) { }
static unsigned int noop_ret(struct irq_data *data) { return 0; }

static int noop_affinity(struct irq_data *data, const struct cpumask *dest,
			 bool force)
{
	irq_data_update_effective_affinity(data, dest);

	return 0;
}

static struct irq_chip fake_irq_chip = {
	.name           = "fake",
	.irq_startup    = noop_ret,
	.irq_shutdown   = noop,
	.irq_enable     = noop,
	.irq_disable    = noop,
	.irq_ack        = noop,
	.irq_mask       = noop,
	.irq_unmask     = noop,
	.irq_set_affinity = noop_affinity,
	.flags          = IRQCHIP_SKIP_SET_WAKE,
};

static int irq_test_setup_fake_irq(struct kunit *test, struct irq_affinity_desc *affd)
{
	struct irq_desc *desc;
	int virq;

	virq = irq_domain_alloc_descs(-1, 1, 0, NUMA_NO_NODE, affd);
	KUNIT_ASSERT_GE(test, virq, 0);

	irq_set_chip_and_handler(virq, &fake_irq_chip, handle_simple_irq);

	desc = irq_to_desc(virq);
	KUNIT_ASSERT_PTR_NE(test, desc, NULL);

	/* On some architectures, IRQs are NOREQUEST | NOPROBE by default. */
	irq_settings_clr_norequest(desc);

	return virq;
}

static void irq_disable_depth_test(struct kunit *test)
{
	struct irq_desc *desc;
	int virq, ret;

	virq = irq_test_setup_fake_irq(test, NULL);

	desc = irq_to_desc(virq);
	KUNIT_ASSERT_PTR_NE(test, desc, NULL);

	ret = request_irq(virq, noop_handler, 0, "test_irq", NULL);
	KUNIT_ASSERT_EQ(test, ret, 0);

	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	disable_irq(virq);
	KUNIT_EXPECT_EQ(test, desc->depth, 1);

	enable_irq(virq);
	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	free_irq(virq, NULL);
}

static void irq_free_disabled_test(struct kunit *test)
{
	struct irq_desc *desc;
	int virq, ret;

	virq = irq_test_setup_fake_irq(test, NULL);

	desc = irq_to_desc(virq);
	KUNIT_ASSERT_PTR_NE(test, desc, NULL);

	ret = request_irq(virq, noop_handler, 0, "test_irq", NULL);
	KUNIT_ASSERT_EQ(test, ret, 0);

	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	disable_irq(virq);
	KUNIT_EXPECT_EQ(test, desc->depth, 1);

	free_irq(virq, NULL);
	KUNIT_EXPECT_GE(test, desc->depth, 1);

	ret = request_irq(virq, noop_handler, 0, "test_irq", NULL);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	free_irq(virq, NULL);
}

static void irq_shutdown_depth_test(struct kunit *test)
{
	struct irq_desc *desc;
	struct irq_data *data;
	int virq, ret;
	struct irq_affinity_desc affinity = {
		.is_managed = 1,
		.mask = CPU_MASK_ALL,
	};

	if (!IS_ENABLED(CONFIG_SMP))
		kunit_skip(test, "requires CONFIG_SMP for managed shutdown");

	virq = irq_test_setup_fake_irq(test, &affinity);

	desc = irq_to_desc(virq);
	KUNIT_ASSERT_PTR_NE(test, desc, NULL);

	data = irq_desc_get_irq_data(desc);
	KUNIT_ASSERT_PTR_NE(test, data, NULL);

	ret = request_irq(virq, noop_handler, 0, "test_irq", NULL);
	KUNIT_ASSERT_EQ(test, ret, 0);

	KUNIT_EXPECT_TRUE(test, irqd_is_activated(data));
	KUNIT_EXPECT_TRUE(test, irqd_is_started(data));
	KUNIT_EXPECT_TRUE(test, irqd_affinity_is_managed(data));

	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	disable_irq(virq);
	KUNIT_EXPECT_EQ(test, desc->depth, 1);

	scoped_guard(raw_spinlock_irqsave, &desc->lock)
		irq_shutdown_and_deactivate(desc);

	KUNIT_EXPECT_FALSE(test, irqd_is_activated(data));
	KUNIT_EXPECT_FALSE(test, irqd_is_started(data));

	KUNIT_EXPECT_EQ(test, irq_activate(desc), 0);
#ifdef CONFIG_SMP
	irq_startup_managed(desc);
#endif

	KUNIT_EXPECT_EQ(test, desc->depth, 1);

	enable_irq(virq);
	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	free_irq(virq, NULL);
}

static void irq_cpuhotplug_test(struct kunit *test)
{
	struct irq_desc *desc;
	struct irq_data *data;
	int virq, ret;
	struct irq_affinity_desc affinity = {
		.is_managed = 1,
	};

	if (!IS_ENABLED(CONFIG_SMP))
		kunit_skip(test, "requires CONFIG_SMP for CPU hotplug");
	if (!get_cpu_device(1))
		kunit_skip(test, "requires more than 1 CPU for CPU hotplug");
	if (!cpu_is_hotpluggable(1))
		kunit_skip(test, "CPU 1 must be hotpluggable");
	if (!cpu_online(1))
		kunit_skip(test, "CPU 1 must be online");

	cpumask_copy(&affinity.mask, cpumask_of(1));

	virq = irq_test_setup_fake_irq(test, &affinity);

	desc = irq_to_desc(virq);
	KUNIT_ASSERT_PTR_NE(test, desc, NULL);

	data = irq_desc_get_irq_data(desc);
	KUNIT_ASSERT_PTR_NE(test, data, NULL);

	ret = request_irq(virq, noop_handler, 0, "test_irq", NULL);
	KUNIT_ASSERT_EQ(test, ret, 0);

	KUNIT_EXPECT_TRUE(test, irqd_is_activated(data));
	KUNIT_EXPECT_TRUE(test, irqd_is_started(data));
	KUNIT_EXPECT_TRUE(test, irqd_affinity_is_managed(data));

	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	disable_irq(virq);
	KUNIT_EXPECT_EQ(test, desc->depth, 1);

	KUNIT_EXPECT_EQ(test, remove_cpu(1), 0);
	KUNIT_EXPECT_GE(test, desc->depth, 1);
	KUNIT_EXPECT_EQ(test, add_cpu(1), 0);

	KUNIT_EXPECT_EQ(test, desc->depth, 1);

	enable_irq(virq);
	KUNIT_EXPECT_TRUE(test, irqd_is_activated(data));
	KUNIT_EXPECT_TRUE(test, irqd_is_started(data));
	KUNIT_EXPECT_EQ(test, desc->depth, 0);

	free_irq(virq, NULL);
}

struct irq_test_state {
	unsigned int calls;
	unsigned int bus_locks;
	unsigned int bus_unlocks;
	enum irqchip_irq_state which;
	bool irq_disabled;
	bool locked;
	bool value;
	int error;
};

static int irq_test_set_state(struct irq_data *data, enum irqchip_irq_state which, bool val)
{
	struct irq_test_state *state = irq_data_get_irq_chip_data(data);

	state->calls++;
	state->which = which;
	state->irq_disabled = irqs_disabled();
	state->locked = raw_spin_is_locked(&irq_to_desc(data->irq)->lock);
	state->value = val;
	return state->error;
}

static void irq_test_bus_lock(struct irq_data *data)
{
	struct irq_test_state *state = irq_data_get_irq_chip_data(data);

	state->bus_locks++;
}

static void irq_test_bus_unlock(struct irq_data *data)
{
	struct irq_test_state *state = irq_data_get_irq_chip_data(data);

	state->bus_unlocks++;
}

static struct irq_chip irq_test_state_chip = {
	.name			= "fake-state",
	.irq_set_irqchip_state	= irq_test_set_state,
};

static struct irq_chip irq_test_bus_chip = {
	.name			= "fake-bus",
	.irq_set_irqchip_state	= irq_test_set_state,
	.irq_bus_lock		= irq_test_bus_lock,
	.irq_bus_sync_unlock	= irq_test_bus_unlock,
};

DEFINE_FREE(irq_test_desc, int,
	if (_T >= 0)
		irq_free_desc(_T));

static void irq_test_expect_percpu_state(struct kunit *test, unsigned int irq,
					 struct irq_test_state *state,
					 enum irqchip_irq_state which, bool locked,
					 bool irq_disabled)
{
	bool irq_restored;
	unsigned long flags;
	int ret;

	state->calls = 0;
	preempt_disable();
	local_save_flags(flags);
	if (irq_disabled)
		local_irq_disable();
	ret = irq_set_percpu_irqchip_state(irq, which, !irq_disabled);
	irq_restored = irqs_disabled() == irq_disabled;
	local_irq_restore(flags);
	preempt_enable();

	KUNIT_EXPECT_EQ(test, ret, state->error);
	KUNIT_EXPECT_EQ(test, state->calls, 1);
	KUNIT_EXPECT_EQ(test, state->which, which);
	KUNIT_EXPECT_EQ(test, state->value, !irq_disabled);
	KUNIT_EXPECT_TRUE(test, state->irq_disabled);
	KUNIT_EXPECT_TRUE(test, irq_restored);
	if (IS_ENABLED(CONFIG_SMP) || IS_ENABLED(CONFIG_DEBUG_SPINLOCK))
		KUNIT_EXPECT_EQ(test, state->locked, locked);
}

static void irq_percpu_state_test(struct kunit *test)
{
	int irq __free(irq_test_desc) = -1;
	struct irq_test_state state = {};
	struct irq_data *data;

	irq = irq_test_setup_fake_irq(test, NULL);
	data = irq_get_irq_data(irq);
	KUNIT_ASSERT_EQ(test, irq_set_chip(irq, &irq_test_state_chip), 0);
	KUNIT_ASSERT_EQ(test, irq_set_chip_data(irq, &state), 0);
	data->percpu_active = IRQ_PERCPU_ACTIVE_SET;
	KUNIT_EXPECT_EQ(test,
			irq_set_percpu_irqchip_state(irq, IRQCHIP_STATE_ACTIVE, true), -EINVAL);
	KUNIT_EXPECT_EQ(test, state.calls, 0);
	KUNIT_ASSERT_EQ(test, irq_set_percpu_devid(irq), 0);

	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, false, false);
	state.error = -EIO;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, false, true);
	state.error = 0;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_PENDING, true, false);

	KUNIT_ASSERT_EQ(test, irq_set_chip(irq, &irq_test_bus_chip), 0);
	KUNIT_EXPECT_EQ(test, data->percpu_active, IRQ_PERCPU_ACTIVE_LOCKED);
	data->percpu_active = IRQ_PERCPU_ACTIVE_SET;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, true, false);
	KUNIT_EXPECT_EQ(test, state.bus_locks, 1);
	KUNIT_EXPECT_EQ(test, state.bus_unlocks, 1);

	KUNIT_ASSERT_EQ(test, irq_set_chip(irq, &irq_test_state_chip), 0);
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, true, false);
}

#ifdef CONFIG_IRQ_DOMAIN_HIERARCHY
static void irq_test_mask_active(struct irq_data *data)
{
	irq_test_set_state(data, IRQCHIP_STATE_ACTIVE, true);
}

static void irq_test_unmask_active(struct irq_data *data)
{
	irq_test_set_state(data, IRQCHIP_STATE_ACTIVE, false);
}

static int irq_test_set_parent_state(struct irq_data *data, enum irqchip_irq_state which, bool val)
{
	if (data->parent_data->chip->irq_mask) {
		if (val)
			irq_chip_mask_parent(data);
		else
			irq_chip_unmask_parent(data);
		return 0;
	}

	return irq_chip_set_parent_state(data, which, val);
}

static struct irq_chip irq_test_mask_chip = {
	.name			= "fake-mask",
	.irq_mask		= irq_test_mask_active,
	.irq_unmask		= irq_test_unmask_active,
};

static struct irq_chip irq_test_parent_state_chip = {
	.name			= "fake-parent-state",
	.irq_set_irqchip_state	= irq_test_set_parent_state,
};

static void irq_stacked_percpu_state_test(struct kunit *test)
{
	int irq __free(irq_test_desc) = -1;
	struct irq_test_state state = {};
	struct irq_data *data;
	struct irq_data parent = {
		.chip		= &irq_test_state_chip,
		.chip_data	= &state,
		.percpu_active	= IRQ_PERCPU_ACTIVE_SET,
	};

	irq = irq_test_setup_fake_irq(test, NULL);
	data = irq_get_irq_data(irq);
	KUNIT_ASSERT_EQ(test, irq_set_chip(irq, &irq_test_parent_state_chip), 0);
	KUNIT_ASSERT_EQ(test, irq_set_percpu_devid(irq), 0);
	parent.irq = irq;
	data->parent_data = &parent;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, true, false);
	data->percpu_active = IRQ_PERCPU_ACTIVE_SET;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, false, false);

	parent.chip = &irq_test_bus_chip;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, true, false);
	parent.chip = &irq_test_state_chip;
	parent.percpu_active = IRQ_PERCPU_ACTIVE_MASK;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, true, false);
	parent.chip = &irq_test_mask_chip;
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, false, false);
	irq_test_expect_percpu_state(test, irq, &state, IRQCHIP_STATE_ACTIVE, false, true);
	data->parent_data = NULL;
}
#endif

static struct kunit_case irq_test_cases[] = {
	KUNIT_CASE(irq_disable_depth_test),
	KUNIT_CASE(irq_free_disabled_test),
	KUNIT_CASE(irq_shutdown_depth_test),
	KUNIT_CASE(irq_cpuhotplug_test),
	KUNIT_CASE(irq_percpu_state_test),
#ifdef CONFIG_IRQ_DOMAIN_HIERARCHY
	KUNIT_CASE(irq_stacked_percpu_state_test),
#endif
	{}
};

static struct kunit_suite irq_test_suite = {
	.name = "irq_test_cases",
	.test_cases = irq_test_cases,
};

kunit_test_suite(irq_test_suite);
MODULE_DESCRIPTION("IRQ unit test suite");
MODULE_LICENSE("GPL");
