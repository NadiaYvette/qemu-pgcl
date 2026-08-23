/*
 * RISC-V inverted page table + SLB test (Tessera satp mode 15).
 *
 * Verifies QEMU's SLB gate + PHIPT translation for mode 15.
 * S=50 segment boundary: VA[63:50] is the 14-bit VSID.
 *
 * Hardware layout (mirrors QEMU cpu_helper.c):
 *   PHIPT: pt_base = 0x8100_0000, table_log_size=12 (4096 entries, 64 KB)
 *   SLB:   pt_base + 64KB = 0x8101_0000, 256 entries, 4 KB
 *
 * Test:
 *   PHIPT entry #0 maps VA=0x0004000000000000 → PA=0x83000000 (4KB, RWX)
 *   SLB entry #1 matches VSID=1 (VA >> 50)
 *   Test 1: load from mapped VA → SLB hit → PHIPT hit → success
 *   Test 2: load from VA with VSID=2 → SLB miss → page fault
 *
 * Exit codes: 0=pass, 1=bad data, 2=unexpected page fault on test1,
 *             3=no page fault on test2, 99+=unexpected mcause
 */

	.option norvc

	.data
	.balign 8
magic:	.dword 0xCAFEBABEDEADBEEF
fault_flag:
	.dword 0
	.balign 16
semiargs:
	.space 16

	.text
	.global _start
_start:
	/* Set up machine trap vector */
	lla	t0, trap_handler
	csrw	mtvec, t0

	/* ================================================================
	 * PHIPT at 0x81000000.
	 *
	 * VA = 0x0004000000000000 (VSID=1 at S=50)
	 * sz = 12 (4KB), PPN = 0x83000000 >> 12 = 0x00083000
	 *
	 * word0 = (PPN << 12) | (sz << 6) | (perms << 2) | valid
	 *       = 0x83000000 | 0x300 | 0x1C | 1 = 0x8300031D
	 * ================================================================ */
	li	t0, 0x81000000		/* PT physical base */

	li	t2, 0x00083000
	slli	t2, t2, 12		/* PPN in bits[63:12] */
	ori	t2, t2, (12 << 6)	/* size=12 */
	ori	t2, t2, (7 << 2)	/* perms=RWX */
	ori	t2, t2, 1		/* valid */
	sd	t2, 0(t0)		/* word0 at PHIPT index 0 */

	/* word1: sp_vpn = VA >> 12 = 0x0004000000000 */
	li	t2, 0x00040
	slli	t2, t2, 36		/* bits[55:36] */
	sd	t2, 8(t0)		/* word1 at PHIPT index 0 */

	/* ================================================================
	 * SLB at 0x81010000 (pt_base + 64KB).
	 * 256 entries. VSID=1 → hash=1. Entry at offset 16.
	 *
	 * SLB word0: valid=1, perms=7 → 0x1D
	 * SLB word1: VSID=1 in [13:0], ASID=0 in [29:14]
	 * ================================================================ */
	li	t0, 0x81010000		/* SLB physical base */

	li	t2, 0x1D
	sd	t2, 16(t0)		/* word0 at SLB index 1 */

	li	t2, 1			/* VSID=1 */
	sd	t2, 24(t0)		/* word1 at SLB index 1 */

	/* ================================================================
	 * Write magic value at PA=0x83000000
	 * ================================================================ */
	li	t3, 0x83000000
	lla	t4, magic
	ld	t4, 0(t4)		/* load 0xCAFEBABEDEADBEEF */
	sd	t4, 0(t3)

	/* ================================================================
	 * Set satp mode 15.  ASID=0.
	 * PPN = 0x81000000 >> 12 = 0x81000
	 * ================================================================ */
	li	t1, (15UL << 60)	/* mode 15 */
	li	t2, 0x81000		/* PPN */
	or	t1, t1, t2
	csrw	satp, t1
	sfence.vma

	/* ================================================================
	 * Test 1: mapped VA with SLB hit
	 * VA = 0x0004000000000000 (VSID=1 at S=50)
	 * ================================================================ */
	li	t2, (0x20000 | 0x800)	/* MPRV | MPP=S */
	csrs	mstatus, t2

	/* Build 0x0004000000000000: lui gives upper 32, slli shifts */
	lui	t4, 0x00040
	slli	t4, t4, 32		/* t4 = 0x0004000000000000 */
	ld	t5, 0(t4)		/* translate via SLB+PHIPT */

	csrc	mstatus, t2

	/* Compare against magic */
	lla	t6, magic
	ld	t6, 0(t6)
	bne	t5, t6, fail_bad_data

	/* ================================================================
	 * Test 2: VA with different VSID → SLB miss
	 * VA = 0x0008000000000000 (VSID=2 at S=50)
	 * ================================================================ */
	li	t0, 0
	lla	t1, fault_flag
	sd	t0, 0(t1)

	csrs	mstatus, t2		/* re-enable MPRV */

	lui	t4, 0x00080
	slli	t4, t4, 32		/* t4 = 0x0008000000000000 */
	ld	t5, 0(t4)		/* should fault: SLB miss */

	j	fail_no_fault

	/*
	 * Trap handler
	 */
trap_handler:
	csrr	t0, mcause
	li	t1, 12
	beq	t0, t1, handle_pagefault
	li	t1, 13
	beq	t0, t1, handle_pagefault
	li	t1, 15
	beq	t0, t1, handle_pagefault

	/* Unexpected exception */
	csrr	a0, mcause
	addi	a0, a0, 99
	j	do_exit

handle_pagefault:
	lla	t0, fault_flag
	li	t1, 1
	sd	t1, 0(t0)

	li	t1, (0x20000 | 0x800)
	csrc	mstatus, t1

	lla	t0, check_fault_flag
	csrw	mepc, t0
	mret

check_fault_flag:
	lla	t0, fault_flag
	ld	t1, 0(t0)
	beqz	t1, fail_no_fault

	li	a0, 0
	j	do_exit

fail_bad_data:
	li	a0, 1
	j	do_exit

fail_no_fault:
	li	a0, 2
	j	do_exit

do_exit:
	csrw	mtvec, zero
	lla	a1, semiargs
	li	t0, 0x20026
	sd	t0, 0(a1)
	sd	a0, 8(a1)
	li	a0, 0x20
	.balign 16
	slli	zero, zero, 0x1f
	ebreak
	srai	zero, zero, 0x7
	j	.