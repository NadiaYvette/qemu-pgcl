/*
 * RISC-V inverted page table test (Tessera satp mode 14/15).
 *
 * Verifies QEMU's inverted page table walk.
 *
 * Test strategy:
 *   1. Set up inverted PT with one mapping VA 0x01000000 -> PA 0x83000000
 *   2. Set satp mode 14
 *   3. Enable MPRV, do test load from mapped VA
 *   4. Disable MPRV, compare result
 *   5. Test unmapped VA: enable MPRV, load -> page fault
 *   6. Disable MPRV, check fault_flag
 *   7. Exit with result
 *
 * Exit codes: 0=pass, 1=bad translation data, 2=no page fault,
 *             99+ = unexpected exception mcause value
 */

	.option norvc

	.text
	.global _start
_start:
	/* Set up machine trap vector */
	lla	t0, trap_handler
	csrw	mtvec, t0

	/* ----- Set up inverted page table at 0x81000000 ----- */
	li	t0, 0x81000000		/* PT physical base */

	/* Hash(VA=0x01000000, size=24, part=0) = 1. Put entry at offset 16.
	 * Entry: VA=0x01000000 -> PA=0x83000000, size=24 (16MB), RWX
	 * PPN = PA >> size_log2 = 0x83000000 >> 24 = 0x83 */
	li	t2, 0x83		/* PPN */
	slli	t2, t2, 12		/* shift to bits[63:12] */
	ori	t2, t2, (24 << 6)	/* size=24 */
	ori	t2, t2, (7 << 2)	/* perms=RWX */
	ori	t2, t2, 1		/* valid */
	sd	t2, 16(t0)		/* word0 at index 1 */

	li	t2, 0x01
	sd	t2, 24(t0)		/* word1: sp_vpn=1 */

	/* ----- Write magic value at PA=0x83000000 ----- */
	li	t3, 0x83000000
	li	t4, 0xCAFEBABEDEADBEEF
	sd	t4, 0(t3)

	/* ----- Set satp mode 14 ----- */
	li	t1, (14UL << 60)	/* mode 14 in bits [63:60] */
	li	t2, 0x81000		/* PPN = 0x81000000 >> 12 */
	or	t1, t1, t2
	csrw	satp, t1
	sfence.vma

	/* ----- Test 1: mapped VA via MPRV ----- */
	/* Enable MPRV: M-mode loads use S-mode translation (MMP=S) */
	li	t2, (0x20000 | 0x800)	/* MPRV | MPP=S */
	csrs	mstatus, t2

	/* Load from mapped VA */
	li	t4, 0x01000000
	ld	t5, 0(t4)		/* should translate to PA=0x83000000 */

	/* Disable MPRV */
	csrc	mstatus, t2

	/* Compare result */
	li	t6, 0xCAFEBABEDEADBEEF
	bne	t5, t6, fail_bad_data

	/* ----- Test 2: unmapped VA -> expect page fault ----- */
	li	t0, 0
	lla	t1, fault_flag
	sd	t0, 0(t1)		/* clear flag */

	/* Re-enable MPRV */
	csrs	mstatus, t2

	li	t4, 0xDEAD0000
	ld	t5, 0(t4)		/* should fault; trap handler skips + disables MPRV */

	/* Reached only if no page fault occurred */
	j	fail_no_fault

	/*
	 * Trap handler
	 */
trap_handler:
	/* Check if it's a page fault (mcause = 12/13/15) */
	csrr	t0, mcause
	li	t1, 12
	beq	t0, t1, handle_pagefault
	li	t1, 13
	beq	t0, t1, handle_pagefault
	li	t1, 15
	beq	t0, t1, handle_pagefault

	/* Unexpected exception - report mcause */
	csrr	a0, mcause
	addi	a0, a0, 99		/* offset to avoid confusion */
	lla	t0, do_exit
	jalr	t0

handle_pagefault:
	/* Set fault_flag = 1 */
	lla	t0, fault_flag
	li	t1, 1
	sd	t1, 0(t0)

	/* Disable MPRV so that code after mret works without translation */
	li	t1, (0x20000 | 0x800)
	csrc	mstatus, t1

	/* Return to the flag-check code, not to the instruction after the fault */
	lla	t0, check_fault_flag
	csrw	mepc, t0
	mret

check_fault_flag:
	/* Verify the fault flag was set */
	lla	t0, fault_flag
	ld	t1, 0(t0)
	beqz	t1, fail_no_fault

	/* ----- All tests passed ----- */
	li	a0, 0
	lla	t0, do_exit
	jalr	t0

fail_bad_data:
	li	a0, 1
	lla	t0, do_exit
	jalr	t0

fail_no_fault:
	li	a0, 2
	lla	t0, do_exit
	jalr	t0

do_exit:
	csrw	mtvec, zero		/* disable custom trap vector */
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

	.data
	.balign 8
fault_flag:
	.dword 0

	.balign 16
semiargs:
	.space 16