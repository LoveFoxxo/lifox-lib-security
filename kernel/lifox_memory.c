// SPDX-License-Identifier: GPL-2.0-only
/* Hierarchical, ABI-preserving Lifox memory admission policy. */
#include <linux/capability.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/mman.h>
#include <linux/moduleparam.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/swap.h>
#include <linux/uaccess.h>
#include <linux/lifox.h>

#include "lifox_security.h"

#define LIFOX_MEM_MAX_WEIGHT 1024
#define LIFOX_MEM_MIN_BUDGET_PAGES 16384ULL

struct lifox_mem_node {
	struct list_head sibling;
	struct list_head children;
	struct lifox_mem_node *parent;
	u32 weight;
	u32 ring;
};

static DEFINE_SPINLOCK(lifox_tree_lock);
static u32 lifox_ring3_nodes;
static u64 lifox_ring3_weight;
static unsigned int lifox_mem_mode = 1;
static int lifox_set_memory_mode(const char *value, const struct kernel_param *kp)
{
	return param_set_uint_minmax(value, kp, 0, 2);
}
static const struct kernel_param_ops lifox_memory_mode_ops = {
	.set = lifox_set_memory_mode,
	.get = param_get_uint,
};
module_param_cb(memory_mode, &lifox_memory_mode_ops, &lifox_mem_mode, 0644);
MODULE_PARM_DESC(memory_mode, "0=audit, 1=balanced, 2=strict");

static struct lifox_mem_node lifox_ring0_root = {
	.sibling = LIST_HEAD_INIT(lifox_ring0_root.sibling),
	.children = LIST_HEAD_INIT(lifox_ring0_root.children),
	.weight = 100,
	.ring = 0,
};
static struct lifox_mem_node lifox_ring3_root = {
	.sibling = LIST_HEAD_INIT(lifox_ring3_root.sibling),
	.children = LIST_HEAD_INIT(lifox_ring3_root.children),
	.weight = 100,
	.ring = 3,
};
static struct lifox_mem_node lifox_ring0_core = {
	.sibling = LIST_HEAD_INIT(lifox_ring0_core.sibling),
	.children = LIST_HEAD_INIT(lifox_ring0_core.children),
	.parent = &lifox_ring0_root,
	.weight = 100,
	.ring = 0,
};
static struct lifox_mem_node lifox_ring0_io = {
	.sibling = LIST_HEAD_INIT(lifox_ring0_io.sibling),
	.children = LIST_HEAD_INIT(lifox_ring0_io.children),
	.parent = &lifox_ring0_root,
	.weight = 75,
	.ring = 0,
};
static struct lifox_mem_node lifox_ring0_crypto = {
	.sibling = LIST_HEAD_INIT(lifox_ring0_crypto.sibling),
	.children = LIST_HEAD_INIT(lifox_ring0_crypto.children),
	.parent = &lifox_ring0_root,
	.weight = 50,
	.ring = 0,
};

static int __init lifox_memory_tree_init(void)
{
	list_add_tail(&lifox_ring0_core.sibling, &lifox_ring0_root.children);
	list_add_tail(&lifox_ring0_io.sibling, &lifox_ring0_root.children);
	list_add_tail(&lifox_ring0_crypto.sibling, &lifox_ring0_root.children);
	return 0;
}
core_initcall(lifox_memory_tree_init);

int lifox_mm_init(struct mm_struct *mm, struct task_struct *owner)
{
	struct lifox_mem_node *node;
	struct lifox_mem_node *parent = &lifox_ring3_root;

	if (!mm)
		return -EINVAL;
	node = kzalloc(sizeof(*node), GFP_KERNEL_ACCOUNT | __GFP_NOWARN);
	if (!node)
		return -ENOMEM;
	INIT_LIST_HEAD(&node->children);
	node->weight = 100;
	node->ring = 3;

	spin_lock(&lifox_tree_lock);
	if (owner && owner->mm && owner->mm->lifox_node)
		parent = owner->mm->lifox_node;
	node->parent = parent;
	list_add_tail(&node->sibling, &parent->children);
	lifox_ring3_nodes++;
	lifox_ring3_weight += node->weight;
	mm->lifox_node = node;
	spin_unlock(&lifox_tree_lock);
	return 0;
}

void lifox_mm_exit(struct mm_struct *mm)
{
	struct lifox_mem_node *node, *parent, *child;

	if (!mm || !mm->lifox_node)
		return;
	spin_lock(&lifox_tree_lock);
	node = mm->lifox_node;
	parent = node->parent ? node->parent : &lifox_ring3_root;
	list_for_each_entry(child, &node->children, sibling)
		child->parent = parent;
	list_splice_tail_init(&node->children, &parent->children);
	list_del(&node->sibling);
	lifox_ring3_nodes--;
	lifox_ring3_weight -= node->weight;
	mm->lifox_node = NULL;
	spin_unlock(&lifox_tree_lock);
	kfree(node);
}

static u64 lifox_node_budget(struct lifox_mem_node *node, u64 *held)
{
	u64 available, budget = LIFOX_MEM_MIN_BUDGET_PAGES;

	if (node == &lifox_ring0_root) {
		*held = (global_node_page_state(NR_SLAB_UNRECLAIMABLE_B) >>
			 PAGE_SHIFT) + global_node_page_state(NR_PAGETABLE);
		available = max_t(u64, totalram_pages(), 1);
		return max_t(u64, available / (lifox_mem_mode == 2 ? 8 : 4),
			     LIFOX_MEM_MIN_BUDGET_PAGES);
	}

	*held = current->mm ? READ_ONCE(current->mm->total_vm) : 0;
	spin_lock(&lifox_tree_lock);
	if (lifox_ring3_weight && lifox_ring3_nodes) {
		available = max_t(u64, totalram_pages(), 1) * 3 / 4;
		budget = mul_u64_u64_div_u64(available, node->weight,
					     lifox_ring3_weight);
		budget = max_t(u64, budget, LIFOX_MEM_MIN_BUDGET_PAGES);
	}
	spin_unlock(&lifox_tree_lock);
	return budget;
}

enum lifox_mem_decision {
	LIFOX_MEM_FULL,
	LIFOX_MEM_HALF,
	LIFOX_MEM_DENY,
};

static enum lifox_mem_decision lifox_decide(struct lifox_mem_node *node,
					    u64 request_pages)
{
	u64 held, budget, hard;
	bool would_restrict;

	if (!node || lifox_mem_mode == 0)
		return LIFOX_MEM_FULL;
	budget = lifox_node_budget(node, &held);
	hard = budget * (lifox_mem_mode == 2 ? 1 : 2);
	if (request_pages > U64_MAX - held)
		return LIFOX_MEM_DENY;
	if (held + request_pages <= budget)
		return LIFOX_MEM_FULL;
	/* A currently low holder receives the full request up to the hard cap. */
	if (held < budget && held + request_pages <= hard)
		return LIFOX_MEM_FULL;
	would_restrict = held < hard && held + request_pages <= hard;
	return would_restrict ? LIFOX_MEM_HALF : LIFOX_MEM_DENY;
}

int lifox_mmap_admit(struct mm_struct *mm, struct file *file,
		     unsigned long len, unsigned long flags)
{
	enum lifox_mem_decision decision;
	u64 pages;

	if (!mm || file || !(flags & MAP_ANONYMOUS) || !len ||
	    lifox_mem_mode == 0 || !mm->lifox_node)
		return 0;
	if (len > ULONG_MAX - (PAGE_SIZE - 1))
		return -ENOMEM;
	pages = (len + PAGE_SIZE - 1) >> PAGE_SHIFT;
	decision = lifox_decide(mm->lifox_node, pages);
	if (decision == LIFOX_MEM_FULL)
		return 0;
	if (decision == LIFOX_MEM_HALF)
		pr_warn_ratelimited("lifox: high ring3 holder; mmap cannot be shortened safely, rejecting\n");
	return -ENOMEM;
}

unsigned long lifox_brk_admit(struct mm_struct *mm, unsigned long oldbrk,
			      unsigned long newbrk)
{
	enum lifox_mem_decision decision;
	u64 request, half;

	if (!mm || newbrk <= oldbrk || !mm->lifox_node || lifox_mem_mode == 0)
		return newbrk;
	request = (newbrk - oldbrk) >> PAGE_SHIFT;
	decision = lifox_decide(mm->lifox_node, request);
	if (decision == LIFOX_MEM_FULL)
		return newbrk;
	if (decision == LIFOX_MEM_DENY)
		return oldbrk;

	/* brk returns the resulting break, so a shorter result is explicit. */
	half = max_t(u64, request / 2, 1);
	return oldbrk + (half << PAGE_SHIFT);
}

bool lifox_ring0_admit(gfp_t gfp, unsigned int order)
{
	enum lifox_mem_decision decision;

	if (system_state < SYSTEM_RUNNING || lifox_mem_mode == 0 ||
	    !(gfp & __GFP_DIRECT_RECLAIM) || (gfp & (__GFP_NOFAIL | __GFP_HIGH)) ||
	    (current->flags & PF_MEMALLOC) || (current->mm && (gfp & __GFP_ACCOUNT)))
		return true;
	/* Never turn an order reduction into an ABI-breaking partial allocation. */
	if (!order && lifox_mem_mode != 2)
		return true;
	decision = lifox_decide(&lifox_ring0_root, (u64)1 << order);
	if (decision == LIFOX_MEM_FULL)
		return true;
	if (!order && !(gfp & __GFP_NORETRY))
		return true;
	return false;
}

long lifox_mem_set_weight(struct mm_struct *mm, unsigned long weight)
{
	struct lifox_mem_node *node;

	if (!mm || !mm->lifox_node || !weight || weight > LIFOX_MEM_MAX_WEIGHT)
		return -EINVAL;
	spin_lock(&lifox_tree_lock);
	node = mm->lifox_node;
	if (weight > node->weight && !capable(CAP_SYS_ADMIN)) {
		spin_unlock(&lifox_tree_lock);
		return -EPERM;
	}
	lifox_ring3_weight -= node->weight;
	lifox_ring3_weight += weight;
	node->weight = weight;
	spin_unlock(&lifox_tree_lock);
	return 0;
}

long lifox_mem_get_status(struct mm_struct *mm, unsigned long user_status)
{
	struct lifox_mem_status status;
	struct lifox_mem_node *node;
	u64 held;

	if (!mm || !mm->lifox_node || !user_status)
		return -EINVAL;
	node = mm->lifox_node;
	memset(&status, 0, sizeof(status));
	spin_lock(&lifox_tree_lock);
	status.ring = node->ring;
	status.weight = node->weight;
	status.node_count = lifox_ring3_nodes;
	spin_unlock(&lifox_tree_lock);
	status.budget_pages = lifox_node_budget(node, &held);
	status.held_pages = held;
	status.mode = lifox_mem_mode;
	if (copy_to_user((void __user *)user_status, &status, sizeof(status)))
		return -EFAULT;
	return 0;
}
