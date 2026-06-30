/*
 *  x86 exception helpers - system code
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "accel/tcg/cpu-ldst.h"
#include "accel/tcg/probe.h"
#include "exec/cputlb.h"
#include "exec/cpu-common.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "exec/page-protection.h"
#include "exec/target_page.h"
#include "exec/tlb-flags.h"
#include "tcg/helper-tcg.h"

typedef struct TranslateParams {
    target_ulong addr;
    target_ulong cr3;
    int pg_mode;
    int mmu_idx;
    int ptw_idx;
    MMUAccessType access_type;
} TranslateParams;

typedef struct TranslateResult {
    hwaddr paddr;
    int prot;
    int page_size;
} TranslateResult;

typedef enum TranslateFaultStage2 {
    S2_NONE,
    S2_GPA,
    S2_GPT,
} TranslateFaultStage2;

typedef struct TranslateFault {
    int exception_index;
    int error_code;
    target_ulong cr2;
    TranslateFaultStage2 stage2;
} TranslateFault;

typedef struct PTETranslate {
    CPUX86State *env;
    TranslateFault *err;
    int ptw_idx;
    void *haddr;
    hwaddr gaddr;
} PTETranslate;

static bool ptw_translate(PTETranslate *inout, hwaddr addr)
{
    int flags;

    inout->gaddr = addr;
    flags = probe_access_full_mmu(inout->env, addr, 0, MMU_DATA_STORE,
                                  inout->ptw_idx, &inout->haddr, NULL);

    if (unlikely(flags & TLB_INVALID_MASK)) {
        TranslateFault *err = inout->err;

        assert(inout->ptw_idx == MMU_NESTED_IDX);
        *err = (TranslateFault){
            .error_code = inout->env->error_code,
            .cr2 = addr,
            .stage2 = S2_GPT,
        };
        return false;
    }
    return true;
}

static inline uint32_t ptw_ldl(const PTETranslate *in, uint64_t ra)
{
    if (likely(in->haddr)) {
        return ldl_p(in->haddr);
    }
    return cpu_ldl_mmuidx_ra(in->env, in->gaddr, in->ptw_idx, ra);
}

static inline uint64_t ptw_ldq(const PTETranslate *in, uint64_t ra)
{
    if (likely(in->haddr)) {
        return ldq_p(in->haddr);
    }
    return cpu_ldq_mmuidx_ra(in->env, in->gaddr, in->ptw_idx, ra);
}

/*
 * Note that we can use a 32-bit cmpxchg for all page table entries,
 * even 64-bit ones, because PG_PRESENT_MASK, PG_ACCESSED_MASK and
 * PG_DIRTY_MASK are all in the low 32 bits.
 */
static bool ptw_setl_slow(const PTETranslate *in, uint32_t old, uint32_t new)
{
    uint32_t cmp;

    CPUState *cpu = env_cpu(in->env);
    /* We are in cpu_exec, and start_exclusive can't be called directly.*/
    g_assert(cpu->running);
    cpu_exec_end(cpu);
    /* Does x86 really perform a rmw cycle on mmio for ptw? */
    start_exclusive();
    cmp = cpu_ldl_mmuidx_ra(in->env, in->gaddr, in->ptw_idx, 0);
    if (cmp == old) {
        cpu_stl_mmuidx_ra(in->env, in->gaddr, new, in->ptw_idx, 0);
    }
    end_exclusive();
    cpu_exec_start(cpu);
    return cmp == old;
}

static inline bool ptw_setl(const PTETranslate *in, uint32_t old, uint32_t set)
{
    if (set & ~old) {
        uint32_t new = old | set;
        if (likely(in->haddr)) {
            old = cpu_to_le32(old);
            new = cpu_to_le32(new);
            return qatomic_cmpxchg((uint32_t *)in->haddr, old, new) == old;
        }
        return ptw_setl_slow(in, old, new);
    }
    return true;
}

/*
 * PGCL #143 dangling-PTE probe v2 (diagnostic): catch FREE-WHILE-MAPPED at the
 * instant of the free.  v1 (freed-frame shadow + 4K-leaf walk-check) caught
 * nothing because QEMU's softmmu TLB caches the dangling translation -- the
 * kernel never tears the dangling PTE down (that IS the bug) so it is never
 * flushed/re-walked after the free, and the frame is usually reused before any
 * re-walk.  v2 keeps a per-frame REVERSE MAP of the last USER (cr3,va) that
 * walked each frame (recorded at TLB-miss-walk time, so it survives TLB
 * caching).  When the guest kernel signals a page FREE (magic cpuid leaf
 * 0x51430001, ebx=4K-frame base, ecx=#frames, via cpu_x86_cpuid), we VALIDATE
 * by walking that (cr3,va) in guest memory: if a present USER PTE STILL maps the
 * frame being freed, that is the dangling PTE -- the count-clean free-while-
 * mapped the in-kernel mapcount/bad_page checks structurally cannot see -- named
 * (cr3,va,frame) from OUTSIDE the kernel, no latency in the rmap race path.
 * Alloc (leaf 0x51430000) clears the reverse map.  Armed by env PGCL_DANGLE.
 */
struct pgcl_rme { uint64_t cr3; uint64_t va; };
static struct pgcl_rme *pgcl_rmap;
static uint64_t pgcl_nframes;
/*
 * Page-table reads must stay within backed RAM: a stale/garbage table entry
 * (churn) or a wrong-level walk can point into the MMIO hole, and a
 * cpu_ldq_mmuidx_ra() to MMIO from this context core-dumps QEMU.  Bound to the
 * -m size used by the rmap-ab runs (2G, well below the i440fx PCI hole).  Run
 * the guest with -cpu max,la57=off so this 4-level walk matches the guest.
 */
#define PGCL_RAMLIMIT (2ULL << 30)

/* set of all guest USER pgds (CR3 phys); declared here so the cross-check can use it */
#define PGCL_MAXPGD 4096
static uint64_t pgcl_pgds[PGCL_MAXPGD];
static int pgcl_npgd;
static unsigned long pgcl_scan_gen;

/*
 * #143 struct-page reader ("layer inversion"): read the guest kernel's OWN
 * authoritative _refcount/_mapcount from the vmemmap (struct page array), so we
 * catch refcount underflow / premature free directly instead of inferring it
 * from page-table walks.  Layout from pahole on the pgcl4 vmlinux:
 *   sizeof(struct page)=64, offsetof(_mapcount)=48, offsetof(_refcount)=52.
 * vmemmap_base = nokaslr 4-level default (run guest -cpu max,la57=off).
 * vmemmap is indexed by CLUSTER pfn; qsig base is in MMUPAGE frames, so
 * cluster_pfn = base >> PAGE_MMUSHIFT (PGCL_MMUSHIFT below; 4 for pgcl4, 0 pgcl0).
 */
#define PGCL_VMEMMAP_BASE   0xffffea0000000000ULL
#define PGCL_PAGE_SIZE      64
#define PGCL_OFF_MAPCOUNT   48
#define PGCL_OFF_REFCOUNT   52
#define PGCL_MMUSHIFT       4

/* Walk a KERNEL va (no U-bit) to its guest physical address; handle huge pages. */
static uint64_t pgcl_kwalk(CPUX86State *env, uint64_t cr3, uint64_t va)
{
    uint64_t base = cr3 & 0x000ffffffffff000ULL;
    static const int sh[4] = { 39, 30, 21, 12 };
    int lvl;

    for (lvl = 0; lvl < 4; lvl++) {
        uint64_t e, pa = base + ((va >> sh[lvl]) & 0x1ff) * 8;

        if (pa >= PGCL_RAMLIMIT) {
            return 0;
        }
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (!(e & 1)) {
            return 0;                       /* not present */
        }
        if (lvl < 3 && (e & 0x80)) {        /* huge leaf (1G @lvl1 / 2M @lvl2) */
            uint64_t hmask = (1ULL << sh[lvl]) - 1;
            return (e & 0x000ffffffffff000ULL & ~hmask) | (va & hmask);
        }
        base = e & 0x000ffffffffff000ULL;
    }
    return base | (va & 0xfff);             /* 4K leaf */
}

/* Read the guest kernel's struct page[cpfn] _refcount/_mapcount.  1 on success. */
static int pgcl_read_page(CPUX86State *env, uint64_t cpfn,
                          int *refcount, int *mapcount)
{
    uint64_t va = PGCL_VMEMMAP_BASE + cpfn * PGCL_PAGE_SIZE;
    uint64_t pa = pgcl_kwalk(env, env->cr[3], va);

    if (!pa || pa + PGCL_OFF_REFCOUNT + 4 > PGCL_RAMLIMIT) {
        return 0;
    }
    *mapcount = (int)cpu_ldl_mmuidx_ra(env, pa + PGCL_OFF_MAPCOUNT, MMU_PHYS_IDX, 0);
    *refcount = (int)cpu_ldl_mmuidx_ra(env, pa + PGCL_OFF_REFCOUNT, MMU_PHYS_IDX, 0);
    return 1;
}

/*
 * #143 underflow scanner with unwindable history: periodically read EVERY
 * cluster's authoritative _refcount/_mapcount and keep a per-cluster ring of
 * recent snapshots.  Flag the kernel's own invariant violations -- mapcount
 * below the -1 "unmapped" floor, or a negative refcount = the refcount/mapcount
 * UNDERFLOW that names #143 -- and dump the trajectory (when it went bad).
 */
#define PGCL_CLUSTER_SHIFT (12 + PGCL_MMUSHIFT)            /* 64K cluster @pgcl4 */
#define PGCL_NCLUSTER      (PGCL_RAMLIMIT >> PGCL_CLUSTER_SHIFT)
#define PGCL_HK            8
struct pgcl_ufc { uint8_t head; uint8_t flagged; int rc[PGCL_HK]; int mc[PGCL_HK]; };
static struct pgcl_ufc *pgcl_uf;
static unsigned long pgcl_uf_hits;

/*
 * #143 THE detector: cross-check the two accounting structures.  Tally the
 * actual present USER sub-PTEs mapping each cluster (across all live pgds), then
 * compare to the kernel's own struct page:
 *   (A) tally>0 but refcount==0  -> a PTE maps a page the kernel has FREED
 *       (premature free / refcount underflow) -- the #143 corruption directly.
 *   (B) refcount>0 but _mapcount+1 != tally -> the kernel's mapcount disagrees
 *       with the real number of sub-PTEs (the under/over-count itself).
 * Run the guest -cpu max,la57=off (4-level walk).  Churn (dead pgds) is pruned
 * on free; remaining noise is filtered by the pgcl0 control showing zero.
 */
static int *pgcl_tally;
static int *pgcl_under_streak;       /* #143: consecutive-scan undercount persistence */
static unsigned long pgcl_pu_reports;
#define PAGE_MMUCOUNT_HINT (1 << PGCL_MMUSHIFT)   /* sub-PTEs per cluster (pgcl4=16) */
static void pgcl_classify_cluster(CPUX86State *env, uint64_t cl,
                                  int *out_npgd, int *out_maxsub);
static unsigned long pgcl_xck_hits;

/*
 * x86 PGDs are slab-allocated (pgd_cache), so a freed PGD never fires the qsig
 * and prune-on-free can't drop it -> pgcl_pgds accumulates dead/reused frames
 * that, walked as page tables, fabricate garbage PTEs (churn).  A LIVE pgd
 * shares the kernel-half PML4 entries with every other live pgd; the current
 * CR3 is always live, so a candidate whose vmemmap-PML4 entry matches the
 * current CR3's is a real pgd.  A reused frame holding other data will not.
 */
static bool pgcl_pgd_live(CPUX86State *env, uint64_t pgd)
{
    uint64_t kidx = (PGCL_VMEMMAP_BASE >> 39) & 0x1ff;
    uint64_t ref = (env->cr[3] & 0x000ffffffffff000ULL) + kidx * 8;
    uint64_t cand = (pgd & 0x000ffffffffff000ULL) + kidx * 8;
    uint64_t re, ce;

    if (ref >= PGCL_RAMLIMIT || cand >= PGCL_RAMLIMIT) {
        return false;
    }
    re = cpu_ldq_mmuidx_ra(env, ref, MMU_PHYS_IDX, 0);
    ce = cpu_ldq_mmuidx_ra(env, cand, MMU_PHYS_IDX, 0);
    return (re & 1) && re == ce;        /* same present kernel vmemmap PUD */
}

static void pgcl_tally_level(CPUX86State *env, uint64_t tbl, int lvl)
{
    static const int sh[4] = { 39, 30, 21, 12 };
    int i, hi = (lvl == 0) ? 256 : 512;
    (void)sh;

    for (i = 0; i < hi; i++) {
        uint64_t pa = tbl + (uint64_t)i * 8, e;

        if (pa >= PGCL_RAMLIMIT) {
            continue;
        }
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (!(e & 1) || !(e & 4)) {
            continue;                       /* present + USER */
        }
        if (lvl == 3) {
            uint64_t cl = ((e & 0x000ffffffffff000ULL) >> 12) >> PGCL_MMUSHIFT;
            if (cl < PGCL_NCLUSTER) {
                pgcl_tally[cl]++;
            }
            continue;
        }
        if (e & 0x80) {
            continue;                       /* huge user leaf: skip (not order-0) */
        }
        pgcl_tally_level(env, e & 0x000ffffffffff000ULL, lvl + 1);
    }
}

/* read struct page[cpfn].flags (offset 0); PG_head=bit6, PG_reserved=bit13 */
static uint64_t pgcl_page_flags(CPUX86State *env, uint64_t cpfn)
{
    uint64_t va = PGCL_VMEMMAP_BASE + cpfn * PGCL_PAGE_SIZE;
    uint64_t pa = pgcl_kwalk(env, env->cr[3], va);

    if (!pa || pa + 8 > PGCL_RAMLIMIT) {
        return 0;
    }
    return cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
}

static void pgcl_xcheck_scan(CPUX86State *env)
{
    uint64_t c;
    int i;
    unsigned long n_inuse = 0, n_match = 0, n_under = 0, n_over = 0, n_freed = 0;

    if (!pgcl_tally) {
        pgcl_tally = g_malloc0(PGCL_NCLUSTER * sizeof(int));
    }
    memset(pgcl_tally, 0, PGCL_NCLUSTER * sizeof(int));
    for (i = 0; i < pgcl_npgd; i++) {
        if (pgcl_pgd_live(env, pgcl_pgds[i])) {     /* skip dead/reused pgd frames */
            pgcl_tally_level(env, pgcl_pgds[i], 0);
        }
    }
    if (!pgcl_under_streak) {
        pgcl_under_streak = g_malloc0(PGCL_NCLUSTER * sizeof(int));
    }
    for (c = 0; c < PGCL_NCLUSTER; c++) {
        int rc, mc;

        if (pgcl_tally[c] == 0) {
            pgcl_under_streak[c] = 0;        /* unmapped: reset persistence */
            continue;                       /* no PTE maps it: nothing to cross-check */
        }
        if (!pgcl_read_page(env, c, &rc, &mc)) {
            continue;
        }
        {
            uint64_t fl = pgcl_page_flags(env, c);
            if ((fl >> 13) & 1) {
                continue;               /* PG_reserved: special page (zero/vdso), untracked */
            }
            if ((fl >> 6) & 1) {
                continue;               /* PG_head: THP, uses _entire_mapcount not _mapcount */
            }
        }
        n_inuse++;
        if (mc < -1 || mc >= 65536) {
            continue;                       /* page_type/odd: skip (not a plain mapcount) */
        }
        if (rc == 0) {
            n_freed++;
            if (pgcl_xck_hits < 64) {
                pgcl_xck_hits++;
                fprintf(stderr, "PGCL143xcheck #%lu FREED-WHILE-MAPPED cpfn=0x%"
                        PRIx64 " refcount=0 mapcount=%d but %d present USER sub-PTEs\n",
                        pgcl_xck_hits, c, mc, pgcl_tally[c]);
            }
        } else if (mc + 1 < pgcl_tally[c]) {
            n_under++;
            pgcl_under_streak[c]++;
            if (pgcl_xck_hits < 64) {
                pgcl_xck_hits++;
                fprintf(stderr, "PGCL143xcheck #%lu MAPCOUNT-UNDERCOUNT cpfn=0x%"
                        PRIx64 " refcount=%d kernel_mapcount=%d (=>%d) < %d present"
                        " USER sub-PTEs\n",
                        pgcl_xck_hits, c, rc, mc, mc + 1, pgcl_tally[c]);
            }
            /* PERSISTENT (not a fork window): undercounted across many scans on a
             * STABLE mapped cluster.  Classify it (capped, no per-free cost):
             *   npgd>>maxsub  (many AS, few sub-PTEs each) => Contract-A large
             *                  anon: mapcount-per-kernel-page is correct = FP.
             *   maxsub~=PAGE_MMUCOUNT, refcount<tally => genuine per-sub-PTE
             *                  undercount => page will be freed while mapped = BUG. */
            if (pgcl_under_streak[c] == 6 && pgcl_pu_reports < 128) {
                int npgd = 0, maxsub = 0;
                pgcl_pu_reports++;
                pgcl_classify_cluster(env, c, &npgd, &maxsub);
                fprintf(stderr, "PGCL143PERSUNDER cpfn=0x%" PRIx64 " refcount=%d"
                        " mapcount=%d(=>%d) tally=%d  npgd_mapping=%d"
                        " max_subPTE_per_pgd=%d  refcount%staly  %s\n",
                        c, rc, mc, mc + 1, pgcl_tally[c], npgd, maxsub,
                        rc < pgcl_tally[c] ? "<" : ">=",
                        (maxsub >= PAGE_MMUCOUNT_HINT / 2 && npgd <= 4
                         && rc < pgcl_tally[c])
                            ? "=> PER-SUBPTE-UNDERCOUNT(BUG?)"
                            : "=> contract-A-anon(likely-FP)");
            }
        } else if (mc + 1 > pgcl_tally[c]) {
            n_over++;
            pgcl_under_streak[c] = 0;
        } else {
            n_match++;
            pgcl_under_streak[c] = 0;
        }
    }
    fprintf(stderr, "PGCL143xck-summary: inuse=%lu match=%lu undercount=%lu"
            " overcount=%lu freed_while_mapped=%lu (npgd=%d mmushift=%d)\n",
            n_inuse, n_match, n_under, n_over, n_freed, pgcl_npgd, PGCL_MMUSHIFT);
}

static void pgcl_uf_scan(CPUX86State *env)
{
    uint64_t c;

    if (!pgcl_uf) {
        pgcl_uf = g_malloc0(PGCL_NCLUSTER * sizeof(*pgcl_uf));
    }
    for (c = 0; c < PGCL_NCLUSTER; c++) {
        struct pgcl_ufc *u = &pgcl_uf[c];
        int rc, mc;

        if (!pgcl_read_page(env, c, &rc, &mc)) {
            continue;
        }
        u->rc[u->head] = rc;
        u->mc[u->head] = mc;
        u->head = (u->head + 1) % PGCL_HK;

        /*
         * offset 48 is a union: _mapcount on an in-use page, page_type on a
         * free/typed page (PGTY_buddy = 0xf0000000 = -268435456).  A genuine
         * mapcount underflow is a SMALL negative (< -1) on a REFERENCED page
         * (rc > 0); exclude the page_type sentinel range.  refcount must never
         * be negative.
         */
        if (((rc > 0 && mc < -1 && mc >= -4096) || rc < 0) &&
            !u->flagged && pgcl_uf_hits < 64) {
            int k;
            u->flagged = 1;
            pgcl_uf_hits++;
            fprintf(stderr, "PGCL143underflow #%lu cpfn=0x%" PRIx64
                    " refcount=%d mapcount=%d  history(rc,mc):",
                    pgcl_uf_hits, c, rc, mc);
            for (k = 0; k < PGCL_HK; k++) {
                int idx = (u->head + k) % PGCL_HK;
                fprintf(stderr, " (%d,%d)", u->rc[idx], u->mc[idx]);
            }
            fprintf(stderr, "\n");
        }
    }
}
static unsigned long pgcl_dangle_hits;
static int pgcl_dangle_armed = -1;
static unsigned long pgcl_n_rec, pgcl_n_free, pgcl_n_alloc;

static int pgcl_dangle_on(void)
{
    if (pgcl_dangle_armed < 0) {
        pgcl_dangle_armed = getenv("PGCL_DANGLE") ? 1 : 0;
        if (pgcl_dangle_armed) {
            pgcl_nframes = (uint64_t)8 << (30 - 12);    /* up to 8G RAM */
            pgcl_rmap = g_malloc0(pgcl_nframes * sizeof(*pgcl_rmap));
            fprintf(stderr, "PGCL143: dangling-PTE probe v2 ACTIVE\n");
        }
    }
    return pgcl_dangle_armed;
}

/*
 * Minimal 4-level x86_64 walk of an arbitrary cr3, reading guest physical
 * memory directly.  Returns the mapped 4K frame for a present USER 4K leaf,
 * else 0.
 */
static int pgcl_walk_dbg;
static uint64_t pgcl_walk(CPUX86State *env, uint64_t cr3, uint64_t va)
{
    uint64_t base = cr3 & 0x000ffffffffff000ULL;
    const int sh[4] = { 39, 30, 21, 12 };
    int lvl;

    for (lvl = 0; lvl < 4; lvl++) {
        uint64_t e, pa = base + ((va >> sh[lvl]) & 0x1ff) * 8;

        if (pa >= PGCL_RAMLIMIT) {
            return 0;                       /* out of backed RAM (MMIO safe) */
        }
        /*
         * Coherent read through the CPU's physical MMU index -- the same
         * primitive ptw_ldq() falls back to.  address_space_read() returned
         * stale page-table data from this helper context.
         */
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (pgcl_walk_dbg) {
            fprintf(stderr, "  walk lvl%d pa=0x%" PRIx64 " e=0x%" PRIx64 "\n",
                    lvl, pa, e);
        }
        if (!(e & 1)) {
            return 0;                       /* not present */
        }
        if (!(e & 4)) {
            return 0;                       /* not USER (PG_USER) */
        }
        if (lvl < 3 && (e & 0x80)) {
            return 0;                       /* huge leaf: not our 4K case */
        }
        base = e & 0x000ffffffffff000ULL;
    }
    return base >> 12;
}

/*
 * #143 v3: set of all guest USER pgds (CR3 phys), recorded on every CR3 load
 * (pgcl_pgd_add from cpu_x86_update_cr3).  Lets us find COLD mappings (a victim
 * sitting in waitpid is not the last accessor, so access-time recording misses
 * it) by a full page-table scan, and check ALL fork-sharers of a freed frame.
 */
void pgcl_pgd_add(uint64_t cr3);
void pgcl_pgd_add(uint64_t cr3)
{
    uint64_t p = cr3 & 0x000ffffffffff000ULL;
    int i;

    if (pgcl_dangle_armed != 1 || !p) {
        return;
    }
    for (i = 0; i < pgcl_npgd; i++) {
        if (pgcl_pgds[i] == p) {
            return;
        }
    }
    if (pgcl_npgd < PGCL_MAXPGD) {
        pgcl_pgds[pgcl_npgd++] = p;
    }
}

/*
 * Prune a pgd when its frame is freed: a stale/reused pgd frame (exited process)
 * walked as a live page table reads garbage -> false FREE-WHILE-MAPPED.  Called
 * for every freed frame; pgd phys == frame << 12.
 */
static void pgcl_pgd_drop(uint64_t pgd_phys)
{
    int i;
    for (i = 0; i < pgcl_npgd; i++) {
        if (pgcl_pgds[i] == pgd_phys) {
            pgcl_pgds[i] = pgcl_pgds[--pgcl_npgd];
            return;
        }
    }
}

/* Recursively record every present USER 4K leaf of one pgd into pgcl_rmap. */
static void pgcl_scan_level(CPUX86State *env, uint64_t root, uint64_t tbl,
                            int lvl, uint64_t va)
{
    static const int sh[4] = { 39, 30, 21, 12 };
    int i, hi = (lvl == 0) ? 256 : 512;     /* lvl0: user half only */

    for (i = 0; i < hi; i++) {
        uint64_t pa = tbl + (uint64_t)i * 8, e, cva;

        if (pa >= PGCL_RAMLIMIT) {
            continue;
        }
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (!(e & 1) || !(e & 4)) {
            continue;                       /* present + USER only */
        }
        cva = va | ((uint64_t)i << sh[lvl]);
        if (lvl == 3) {                     /* 4K leaf */
            uint64_t f = (e & 0x000ffffffffff000ULL) >> 12;
            if (f < pgcl_nframes) {
                pgcl_rmap[f].cr3 = root;
                pgcl_rmap[f].va = cva;
            }
            /* deep-history: a mapping snapshot (kind 5) per present USER leaf.
             * A (cr3,va)->cpfn mapping that PERSISTS across a FREE of cpfn = the
             * orphaned/dangling PTE (unmap decremented counts but left the PTE).
             * a=cr3 frame, b=scan_gen, rip=va, off=sub-index. */
            {
                extern void pgcl_hist_put(uint8_t, uint32_t, int32_t, int32_t,
                                          uint64_t, uint8_t, uint8_t);
                static int pgcl_mapsnap = -1;   /* off by default (too sparse + huge) */
                if (pgcl_mapsnap < 0) {
                    pgcl_mapsnap = getenv("PGCL_MAPSNAP") ? 1 : 0;
                }
                if (pgcl_mapsnap) {
                    pgcl_hist_put(5, (uint32_t)(f >> PGCL_MMUSHIFT),
                                  (int32_t)(root >> 12), (int32_t)pgcl_scan_gen,
                                  cva, (uint8_t)env_cpu(env)->cpu_index,
                                  (uint8_t)(f & ((1u << PGCL_MMUSHIFT) - 1)));
                }
            }
            continue;
        }
        if (e & 0x80) {
            continue;                       /* huge leaf: not our 4K case */
        }
        pgcl_scan_level(env, root, e & 0x000ffffffffff000ULL, lvl + 1, cva);
    }
}

/* Full scan of all known pgds -> repopulate the reverse map (incl. cold maps). */
static void pgcl_scan_all(CPUX86State *env)
{
    int i;
    pgcl_scan_gen++;
    for (i = 0; i < pgcl_npgd; i++) {
        pgcl_scan_level(env, pgcl_pgds[i], pgcl_pgds[i], 0, 0);
    }
}

/* At a free, check EVERY known pgd at the recorded va for a dangling map of f. */
static int pgcl_check_all_pgds(CPUX86State *env, uint64_t f, uint64_t va)
{
    int i, hits = 0;
    for (i = 0; i < pgcl_npgd; i++) {
        if (pgcl_walk(env, pgcl_pgds[i], va) == f) {
            if (pgcl_dangle_hits < 256) {
                pgcl_dangle_hits++;
                fprintf(stderr,
                    "PGCL143dangle #%lu: FREE-WHILE-MAPPED frame=0x%" PRIx64
                    " still mapped by USER pte cr3=0x%" PRIx64 " va=0x%" PRIx64
                    " (scan_gen=%lu npgd=%d)\n",
                    pgcl_dangle_hits, f, pgcl_pgds[i], va,
                    pgcl_scan_gen, pgcl_npgd);
                /*
                 * Dump the freeing context's guest kernel stack = the path that
                 * is freeing a still-mapped page (the buggy under-removal/free).
                 */
                if (pgcl_dangle_hits <= 8) {
                    uint64_t stk[64];
                    int j;
                    if (cpu_memory_rw_debug(env_cpu(env), env->regs[R_ESP],
                                            (uint8_t *)stk, sizeof stk,
                                            false) == 0) {
                        fprintf(stderr, "PGCL143danglepath rsp=0x%llx:\n",
                                (unsigned long long)env->regs[R_ESP]);
                        for (j = 0; j < 64; j++) {
                            if (stk[j] >= 0xffffffff81000000ULL &&
                                stk[j] <  0xffffffff82a00000ULL) {
                                fprintf(stderr, "  %016llx\n",
                                        (unsigned long long)stk[j]);
                            }
                        }
                    }
                }
            }
            hits++;
        }
    }
    return hits;
}

/*
 * Fresh, targeted at-free scan: walk one pgd's whole user half RIGHT NOW (no
 * reliance on the sparse reverse map) for a present USER 4K leaf whose frame
 * lands in cluster `cl`.  Returns the leaf frame (and its va) on first hit, else
 * 0.  This is what catches the transient premature-free that periodic sampling
 * misses: at the instant the cluster returns to buddy, is anyone still mapping it?
 */
static uint64_t pgcl_find_in_cluster(CPUX86State *env, uint64_t tbl, int lvl,
                                     uint64_t va, uint64_t cl, uint64_t *out_va)
{
    static const int sh[4] = { 39, 30, 21, 12 };
    int i, hi = (lvl == 0) ? 256 : 512;

    for (i = 0; i < hi; i++) {
        uint64_t pa = tbl + (uint64_t)i * 8, e, cva;

        if (pa >= PGCL_RAMLIMIT) {
            continue;
        }
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (!(e & 1) || !(e & 4)) {
            continue;                       /* present + USER only */
        }
        cva = va | ((uint64_t)i << sh[lvl]);
        if (lvl == 3) {
            uint64_t f = (e & 0x000ffffffffff000ULL) >> 12;
            if ((f >> PGCL_MMUSHIFT) == cl) {
                *out_va = cva;
                return f;
            }
            continue;
        }
        if (e & 0x80) {
            continue;                       /* huge leaf: not our 4K case */
        }
        {
            uint64_t r = pgcl_find_in_cluster(env, e & 0x000ffffffffff000ULL,
                                              lvl + 1, cva, cl, out_va);
            if (r) {
                return r;
            }
        }
    }
    return 0;
}

/* Count present USER 4K leaves into cluster `cl` within ONE pgd (its sub-PTE
 * mappings in that address space).  Used to classify a PERSUNDER cluster:
 *   many pgds x few sub-PTEs each  => Contract-A large anon (mapcount per kernel
 *                                     page is CORRECT; PERSUNDER = false positive)
 *   few pgds  x ~PAGE_MMUCOUNT each => per-sub-PTE undercount = the #143 bug. */
static int pgcl_count_in_cluster(CPUX86State *env, uint64_t tbl, int lvl,
                                 uint64_t cl)
{
    int i, hi = (lvl == 0) ? 256 : 512, n = 0;

    for (i = 0; i < hi; i++) {
        uint64_t pa = tbl + (uint64_t)i * 8, e;

        if (pa >= PGCL_RAMLIMIT) {
            continue;
        }
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (!(e & 1) || !(e & 4)) {
            continue;
        }
        if (lvl == 3) {
            if (((e & 0x000ffffffffff000ULL) >> 12 >> PGCL_MMUSHIFT) == cl) {
                n++;
            }
            continue;
        }
        if (e & 0x80) {
            continue;
        }
        n += pgcl_count_in_cluster(env, e & 0x000ffffffffff000ULL, lvl + 1, cl);
    }
    return n;
}

/* Classify a cluster's mappings across all live pgds: how many distinct address
 * spaces map it, and the most sub-PTEs any single one uses. */
static void pgcl_classify_cluster(CPUX86State *env, uint64_t cl,
                                  int *out_npgd, int *out_maxsub)
{
    int i, npgd = 0, maxsub = 0;
    for (i = 0; i < pgcl_npgd; i++) {
        int n;
        if (!pgcl_pgd_live(env, pgcl_pgds[i])) {
            continue;
        }
        n = pgcl_count_in_cluster(env, pgcl_pgds[i], 0, cl);
        if (n > 0) {
            npgd++;
            if (n > maxsub) {
                maxsub = n;
            }
        }
    }
    *out_npgd = npgd;
    *out_maxsub = maxsub;
}

/* Check every live pgd for a present USER PTE still mapping cluster `cl`.
 * (Kept for targeted use; NOT called per-free -- the walk perturbs the race.) */
static G_GNUC_UNUSED int pgcl_cluster_dangle_at_free(CPUX86State *env, uint64_t cl)
{
    int i, hits = 0;
    /* Cheap pre-filter: only clusters that were mapped as of the last periodic
     * cross-check (<=64 frees ago) can plausibly be freed-while-mapped.  A stale
     * tally only causes an extra confirming walk (which returns 0), never a false
     * positive.  This bounds the cost to recently-mapped freed clusters. */
    if (!pgcl_tally || cl >= PGCL_NCLUSTER || pgcl_tally[cl] == 0) {
        return 0;
    }
    for (i = 0; i < pgcl_npgd; i++) {
        uint64_t va = 0, f;
        if (!pgcl_pgd_live(env, pgcl_pgds[i])) {
            continue;
        }
        f = pgcl_find_in_cluster(env, pgcl_pgds[i], 0, 0, cl, &va);
        if (f && pgcl_dangle_hits < 256) {
            extern int pgcl_rc_dump(uint64_t cpfn, int only_interesting);
            pgcl_dangle_hits++;
            hits++;
            fprintf(stderr,
                "PGCL143dangleAF #%lu: FREE-WHILE-MAPPED cl=0x%" PRIx64
                " frame=0x%" PRIx64 " still mapped USER cr3=0x%" PRIx64
                " va=0x%" PRIx64 " (npgd=%d)\n",
                pgcl_dangle_hits, cl, f, pgcl_pgds[i], va, pgcl_npgd);
            pgcl_rc_dump(cl, 0);    /* the refcount/mapcount history that led here */
        }
    }
    return hits;
}

/* #143 post-mortem: print EVERY present USER leaf into cluster `cl` in one pgd. */
static void pgcl_pm_print(CPUX86State *env, uint64_t tbl, int lvl, uint64_t va,
                          uint64_t cl, uint64_t cr3, int *n)
{
    static const int sh[4] = { 39, 30, 21, 12 };
    int i, hi = (lvl == 0) ? 256 : 512;

    for (i = 0; i < hi; i++) {
        uint64_t pa = tbl + (uint64_t)i * 8, e, cva;

        if (pa >= PGCL_RAMLIMIT) {
            continue;
        }
        e = cpu_ldq_mmuidx_ra(env, pa, MMU_PHYS_IDX, 0);
        if (!(e & 1) || !(e & 4)) {
            continue;
        }
        cva = va | ((uint64_t)i << sh[lvl]);
        if (lvl == 3) {
            uint64_t f = (e & 0x000ffffffffff000ULL) >> 12;
            if ((f >> PGCL_MMUSHIFT) == cl) {
                if (*n < 256) {
                    fprintf(stderr, "PGCL143PM   cl=0x%" PRIx64 " frame=0x%"
                            PRIx64 " sub=%u cr3=0x%" PRIx64 " va=0x%" PRIx64
                            " pte=0x%" PRIx64 "\n", cl, f,
                            (unsigned)(f & ((1u << PGCL_MMUSHIFT) - 1)),
                            cr3, cva, e);
                }
                (*n)++;
            }
            continue;
        }
        if (e & 0x80) {
            continue;
        }
        pgcl_pm_print(env, e & 0x000ffffffffff000ULL, lvl + 1, cva, cl, cr3, n);
    }
}

/* Post-mortem (called from dump_page via magic cpuid 0x51430004, ebx=4K base):
 * walk the FAULTING pgd + every tracked live pgd for any present USER PTE still
 * mapping the just-dumped cluster.  Any hit = the dangling/stale PTE that the
 * refcount/mapcount accounting never tracked -- the #143 root cause -- shown
 * with (cr3,va,sub).  One-time at the crash => zero race perturbation. */
void pgcl_postmortem_walk(CPUX86State *env, uint64_t base);
void pgcl_postmortem_walk(CPUX86State *env, uint64_t base)
{
    uint64_t cl = base >> PGCL_MMUSHIFT;
    uint64_t cur = env->cr[3] & 0x000ffffffffff000ULL;
    int i, n = 0;

    if (!pgcl_dangle_on()) {
        return;
    }
    fprintf(stderr, "PGCL143PM-walk base=0x%" PRIx64 " cl=0x%" PRIx64
            " faulting_cr3=0x%" PRIx64 " npgd=%d\n", base, cl, cur, pgcl_npgd);
    /* the faulting process first (its context ran dump_page) */
    if (cur && cur < PGCL_RAMLIMIT) {
        pgcl_pm_print(env, cur, 0, 0, cl, cur, &n);
    }
    /* then every other tracked live pgd (fork-sharers, other processes) */
    for (i = 0; i < pgcl_npgd; i++) {
        if (pgcl_pgds[i] == cur || !pgcl_pgd_live(env, pgcl_pgds[i])) {
            continue;
        }
        pgcl_pm_print(env, pgcl_pgds[i], 0, 0, cl, pgcl_pgds[i], &n);
    }
    fprintf(stderr, "PGCL143PM-walk cl=0x%" PRIx64 " total_present_USER_PTEs=%d"
            " (cluster is being dumped/freed: any PTE here is DANGLING)\n",
            cl, n);
}

void pgcl_dangle_signal(CPUX86State *env, uint64_t base, uint64_t count,
                        int freed);
void pgcl_dangle_signal(CPUX86State *env, uint64_t base, uint64_t count,
                        int freed)
{
    uint64_t i;

    if (!pgcl_dangle_on() || !pgcl_rmap) {
        return;
    }
    /* Refresh the reverse map periodically so cold mappings are covered. */
    if (freed && (pgcl_n_free % 64) == 0) {
        pgcl_xcheck_scan(env);         /* PTE-tally vs struct-page accounting cross-check (primary) */
    }
    if (freed && (pgcl_n_free % 128) == 0) {
        pgcl_uf_scan(env);             /* authoritative refcount/mapcount underflow scan */
    }
    if (freed && (pgcl_n_free % 512) == 0) {
        pgcl_scan_all(env);            /* pgd reverse-map for the dangle cross-check */
    }
    if (freed) {
        /*
         * SELF-TEST of the struct-page reader: at free, the kernel's own
         * _refcount must read 0 and _mapcount -1 (page returning to buddy).
         * Garbage here => wrong vmemmap base / layout / MMUSHIFT.
         */
        if (pgcl_n_free < 12) {
            uint64_t cpfn = base >> PGCL_MMUSHIFT;
            int rc = -77, mc = -77, ok;
            ok = pgcl_read_page(env, cpfn, &rc, &mc);
            fprintf(stderr, "PGCL143pgread: free base=0x%" PRIx64 " cpfn=0x%"
                    PRIx64 " ok=%d refcount=%d mapcount=%d %s\n",
                    base, cpfn, ok, rc, mc,
                    (ok && rc == 0 && mc == -1) ? "READER-OK" :
                    (ok ? "UNEXPECTED" : "READ-FAIL"));
        }
        {
            /* dump the refcount/mapcount write-history of interesting
             * (multi-ref) clusters being freed = the trajectory + RIPs that led
             * to this free (the "unwindable history"). */
            extern int pgcl_rc_dump(uint64_t cpfn, int only_interesting);
            static unsigned long ndump;
            uint64_t cf = base >> PGCL_MMUSHIFT;
            uint64_t cc = base + count;
            /* NB: the fresh at-free pgd walk (pgcl_cluster_dangle_at_free) is too
             * perturbing -- it suppressed the race (killinit 0/4).  Detection is
             * instead done with ZERO per-free cost via the periodic-xcheck
             * persistent-undercount tracker (PGCL143PERSUNDER). */
            for (; (cf << PGCL_MMUSHIFT) < cc && ndump < 96; cf++) {
                if (pgcl_rc_dump(cf, 1)) {
                    ndump++;
                }
            }
        }
        pgcl_n_free++;
    } else {
        pgcl_n_alloc++;
    }
    /* deep-history ring: one free(2)/alloc(3) event per qsig (base cpfn, count) */
    {
        extern void pgcl_hist_put(uint8_t, uint32_t, int32_t, int32_t,
                                  uint64_t, uint8_t, uint8_t);
        pgcl_hist_put(freed ? 2 : 3, (uint32_t)(base >> PGCL_MMUSHIFT),
                      (int32_t)count, 0, 0,
                      (uint8_t)env_cpu(env)->cpu_index, 0);
    }
    for (i = 0; i < count; i++) {
        uint64_t f = base + i;
        if (f >= pgcl_nframes) {
            break;
        }
        if (freed) {
            struct pgcl_rme r = pgcl_rmap[f];
            pgcl_pgd_drop(f << 12);         /* prune if this frame was a pgd */
            /*
             * The periodic full scan populates (cr3,va) even for COLD frames
             * (the victim's long-lived mapping).  Check EVERY known pgd at the
             * recorded va so all fork-sharers of f are tested -- a present USER
             * PTE still mapping f while it is being freed is the dangling-PTE
             * premature-free that the in-kernel mapcount checks cannot see.
             */
            if (r.va) {
                pgcl_check_all_pgds(env, f, r.va);
            }
        } else {
            pgcl_rmap[f].cr3 = 0;           /* (re)alloc: forget old mapper */
            pgcl_rmap[f].va = 0;
        }
    }
}

static inline void pgcl_rmap_record(CPUX86State *env, uint64_t frame,
                                    uint64_t cr3, uint64_t va)
{
    if (pgcl_rmap && frame < pgcl_nframes) {
        if (pgcl_n_rec < 4) {
            uint64_t w;
            pgcl_walk_dbg = 1;
            w = pgcl_walk(env, cr3, va);        /* PTE is present right now */
            pgcl_walk_dbg = 0;
            fprintf(stderr, "PGCL143rec: frame=0x%" PRIx64 " cr3=0x%" PRIx64
                    " va=0x%" PRIx64 " selftest=0x%" PRIx64 " %s\n",
                    frame, cr3 & 0x000ffffffffff000ULL, va, w,
                    w == frame ? "WALK-OK" : "WALK-BROKEN");
        }
        pgcl_n_rec++;
        pgcl_rmap[frame].cr3 = cr3;
        pgcl_rmap[frame].va = va;
    }
}

static bool mmu_translate(CPUX86State *env, const TranslateParams *in,
                          TranslateResult *out, TranslateFault *err,
                          uint64_t ra)
{
    const target_ulong addr = in->addr;
    const int pg_mode = in->pg_mode;
    const bool is_user = is_mmu_index_user(in->mmu_idx);
    const MMUAccessType access_type = in->access_type;
    uint64_t ptep, pte, rsvd_mask;
    PTETranslate pte_trans = {
        .env = env,
        .err = err,
        .ptw_idx = in->ptw_idx,
    };
    hwaddr pte_addr, paddr;
    uint32_t pkr;
    int page_size;
    int error_code;
    int prot;

 restart_all:
    rsvd_mask = ~MAKE_64BIT_MASK(0, env_archcpu(env)->phys_bits);
    rsvd_mask &= PG_ADDRESS_MASK;
    if (!(pg_mode & PG_MODE_NXE)) {
        rsvd_mask |= PG_NX_MASK;
    }

    if (pg_mode & PG_MODE_PAE) {
#ifdef TARGET_X86_64
        if (pg_mode & PG_MODE_LMA) {
            if (pg_mode & PG_MODE_LA57) {
                /*
                 * Page table level 5
                 */
                pte_addr = (in->cr3 & ~0xfff) + (((addr >> 48) & 0x1ff) << 3);
                if (!ptw_translate(&pte_trans, pte_addr)) {
                    return false;
                }
            restart_5:
                pte = ptw_ldq(&pte_trans, ra);
                if (!(pte & PG_PRESENT_MASK)) {
                    goto do_fault;
                }
                if (pte & (rsvd_mask | PG_PSE_MASK)) {
                    goto do_fault_rsvd;
                }
                if (!ptw_setl(&pte_trans, pte, PG_ACCESSED_MASK)) {
                    goto restart_5;
                }
                ptep = pte ^ PG_NX_MASK;
            } else {
                pte = in->cr3;
                ptep = PG_NX_MASK | PG_USER_MASK | PG_RW_MASK;
            }

            /*
             * Page table level 4
             */
            pte_addr = (pte & PG_ADDRESS_MASK) + (((addr >> 39) & 0x1ff) << 3);
            if (!ptw_translate(&pte_trans, pte_addr)) {
                return false;
            }
        restart_4:
            pte = ptw_ldq(&pte_trans, ra);
            if (!(pte & PG_PRESENT_MASK)) {
                goto do_fault;
            }
            if (pte & (rsvd_mask | PG_PSE_MASK)) {
                goto do_fault_rsvd;
            }
            if (!ptw_setl(&pte_trans, pte, PG_ACCESSED_MASK)) {
                goto restart_4;
            }
            ptep &= pte ^ PG_NX_MASK;

            /*
             * Page table level 3
             */
            pte_addr = (pte & PG_ADDRESS_MASK) + (((addr >> 30) & 0x1ff) << 3);
            if (!ptw_translate(&pte_trans, pte_addr)) {
                return false;
            }
        restart_3_lma:
            pte = ptw_ldq(&pte_trans, ra);
            if (!(pte & PG_PRESENT_MASK)) {
                goto do_fault;
            }
            if (pte & rsvd_mask) {
                goto do_fault_rsvd;
            }
            if (!ptw_setl(&pte_trans, pte, PG_ACCESSED_MASK)) {
                goto restart_3_lma;
            }
            ptep &= pte ^ PG_NX_MASK;
            if (pte & PG_PSE_MASK) {
                /* 1 GB page */
                page_size = 1024 * 1024 * 1024;
                goto do_check_protect;
            }
        } else
#endif
        {
            /*
             * Page table level 3
             */
            pte_addr = (in->cr3 & 0xffffffe0ULL) + ((addr >> 27) & 0x18);
            if (!ptw_translate(&pte_trans, pte_addr)) {
                return false;
            }
            rsvd_mask |= PG_HI_USER_MASK;
        restart_3_nolma:
            pte = ptw_ldq(&pte_trans, ra);
            if (!(pte & PG_PRESENT_MASK)) {
                goto do_fault;
            }
            if (pte & (rsvd_mask | PG_NX_MASK)) {
                goto do_fault_rsvd;
            }
            if (!ptw_setl(&pte_trans, pte, PG_ACCESSED_MASK)) {
                goto restart_3_nolma;
            }
            ptep = PG_NX_MASK | PG_USER_MASK | PG_RW_MASK;
        }

        /*
         * Page table level 2
         */
        pte_addr = (pte & PG_ADDRESS_MASK) + (((addr >> 21) & 0x1ff) << 3);
        if (!ptw_translate(&pte_trans, pte_addr)) {
            return false;
        }
    restart_2_pae:
        pte = ptw_ldq(&pte_trans, ra);
        if (!(pte & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        if (pte & rsvd_mask) {
            goto do_fault_rsvd;
        }
        if (pte & PG_PSE_MASK) {
            /* 2 MB page */
            page_size = 2048 * 1024;
            ptep &= pte ^ PG_NX_MASK;
            goto do_check_protect;
        }
        if (!ptw_setl(&pte_trans, pte, PG_ACCESSED_MASK)) {
            goto restart_2_pae;
        }
        ptep &= pte ^ PG_NX_MASK;

        /*
         * Page table level 1
         */
        pte_addr = (pte & PG_ADDRESS_MASK) + (((addr >> 12) & 0x1ff) << 3);
        if (!ptw_translate(&pte_trans, pte_addr)) {
            return false;
        }
        pte = ptw_ldq(&pte_trans, ra);
        if (!(pte & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        if (pte & rsvd_mask) {
            goto do_fault_rsvd;
        }
        /* combine pde and pte nx, user and rw protections */
        ptep &= pte ^ PG_NX_MASK;
        page_size = 4096;
        /* #143 v2: remember the last USER mapper of this frame (survives the
         * QEMU TLB cache); validated against the page tables at free time. */
        if (unlikely(pgcl_dangle_on() && (pte & PG_USER_MASK))) {
            pgcl_rmap_record(env, (pte & PG_ADDRESS_MASK) >> 12,
                             (uint64_t)in->cr3, (uint64_t)addr);
        }
    } else if (pg_mode & PG_MODE_PG) {
        /*
         * Page table level 2
         */
        pte_addr = (in->cr3 & 0xfffff000ULL) + ((addr >> 20) & 0xffc);
        if (!ptw_translate(&pte_trans, pte_addr)) {
            return false;
        }
    restart_2_nopae:
        pte = ptw_ldl(&pte_trans, ra);
        if (!(pte & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        ptep = pte | PG_NX_MASK;

        /* if PSE bit is set, then we use a 4MB page */
        if ((pte & PG_PSE_MASK) && (pg_mode & PG_MODE_PSE)) {
            page_size = 4096 * 1024;
            /*
             * Bits 20-13 provide bits 39-32 of the address, bit 21 is reserved.
             * Leave bits 20-13 in place for setting accessed/dirty bits below.
             */
            pte = (uint32_t)pte | ((pte & 0x1fe000LL) << (32 - 13));
            rsvd_mask = 0x200000;
            goto do_check_protect_pse36;
        }
        if (!ptw_setl(&pte_trans, pte, PG_ACCESSED_MASK)) {
            goto restart_2_nopae;
        }

        /*
         * Page table level 1
         */
        pte_addr = (pte & ~0xfffu) + ((addr >> 10) & 0xffc);
        if (!ptw_translate(&pte_trans, pte_addr)) {
            return false;
        }
        pte = ptw_ldl(&pte_trans, ra);
        if (!(pte & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        /* combine pde and pte user and rw protections */
        ptep &= pte | PG_NX_MASK;
        page_size = 4096;
        rsvd_mask = 0;
    } else {
        /*
         * No paging (real mode), let's tentatively resolve the address as 1:1
         * here, but conditionally still perform an NPT walk on it later.
         */
        page_size = 0x40000000;
        paddr = in->addr;
        prot = PAGE_READ | PAGE_WRITE | PAGE_EXEC;
        goto stage2;
    }

do_check_protect:
    rsvd_mask |= (page_size - 1) & PG_ADDRESS_MASK & ~PG_PSE_PAT_MASK;
do_check_protect_pse36:
    if (pte & rsvd_mask) {
        goto do_fault_rsvd;
    }
    ptep ^= PG_NX_MASK;

    /* can the page can be put in the TLB?  prot will tell us */
    if (is_user && !(ptep & PG_USER_MASK)) {
        goto do_fault_protect;
    }

    prot = 0;
    if (!is_mmu_index_smap(in->mmu_idx) || !(ptep & PG_USER_MASK)) {
        prot |= PAGE_READ;
        if ((ptep & PG_RW_MASK) || !(is_user || (pg_mode & PG_MODE_WP))) {
            prot |= PAGE_WRITE;
        }
    }
    if (!(ptep & PG_NX_MASK) &&
        (is_user ||
         !((pg_mode & PG_MODE_SMEP) && (ptep & PG_USER_MASK)))) {
        prot |= PAGE_EXEC;
    }

    if (ptep & PG_USER_MASK) {
        pkr = pg_mode & PG_MODE_PKE ? env->pkru : 0;
    } else {
        pkr = pg_mode & PG_MODE_PKS ? env->pkrs : 0;
    }
    if (pkr) {
        uint32_t pk = (pte & PG_PKRU_MASK) >> PG_PKRU_BIT;
        uint32_t pkr_ad = (pkr >> pk * 2) & 1;
        uint32_t pkr_wd = (pkr >> pk * 2) & 2;
        uint32_t pkr_prot = PAGE_READ | PAGE_WRITE | PAGE_EXEC;

        if (pkr_ad) {
            pkr_prot &= ~(PAGE_READ | PAGE_WRITE);
        } else if (pkr_wd && (is_user || (pg_mode & PG_MODE_WP))) {
            pkr_prot &= ~PAGE_WRITE;
        }
        if ((pkr_prot & (1 << access_type)) == 0) {
            goto do_fault_pk_protect;
        }
        prot &= pkr_prot;
    }

    if ((prot & (1 << access_type)) == 0) {
        goto do_fault_protect;
    }

    /* yes, it can! */
    {
        uint32_t set = PG_ACCESSED_MASK;
        if (access_type == MMU_DATA_STORE) {
            set |= PG_DIRTY_MASK;
        } else if (!(pte & PG_DIRTY_MASK)) {
            /*
             * Only set write access if already dirty...
             * otherwise wait for dirty access.
             */
            prot &= ~PAGE_WRITE;
        }
        if (!ptw_setl(&pte_trans, pte, set)) {
            /*
             * We can arrive here from any of 3 levels and 2 formats.
             * The only safe thing is to restart the entire lookup.
             */
            goto restart_all;
        }
    }

    /* merge offset within page */
    paddr = (pte & PG_ADDRESS_MASK & ~(page_size - 1)) | (addr & (page_size - 1));
 stage2:

    /*
     * Note that NPT is walked (for both paging structures and final guest
     * addresses) using the address with the A20 bit set.
     */
    if (in->ptw_idx == MMU_NESTED_IDX) {
        CPUTLBEntryFull *full;
        int flags, nested_page_size;

        flags = probe_access_full_mmu(env, paddr, 0, access_type,
                                      MMU_NESTED_IDX, &pte_trans.haddr, &full);
        if (unlikely(flags & TLB_INVALID_MASK)) {
            *err = (TranslateFault){
                .error_code = env->error_code,
                .cr2 = paddr,
                .stage2 = S2_GPA,
            };
            return false;
        }

        /* Merge stage1 & stage2 protection bits. */
        prot &= full->prot;

        /* Re-verify resulting protection. */
        if ((prot & (1 << access_type)) == 0) {
            goto do_fault_protect;
        }

        /* Merge stage1 & stage2 addresses to final physical address. */
        nested_page_size = 1 << full->lg_page_size;
        paddr = (full->phys_addr & ~(nested_page_size - 1))
              | (paddr & (nested_page_size - 1));

        /*
         * Use the larger of stage1 & stage2 page sizes, so that
         * invalidation works.
         */
        if (nested_page_size > page_size) {
            page_size = nested_page_size;
        }
    }

    out->paddr = paddr & x86_get_a20_mask(env);
    out->prot = prot;
    out->page_size = page_size;
    return true;

 do_fault_rsvd:
    error_code = PG_ERROR_RSVD_MASK;
    goto do_fault_cont;
 do_fault_protect:
    error_code = PG_ERROR_P_MASK;
    goto do_fault_cont;
 do_fault_pk_protect:
    assert(access_type != MMU_INST_FETCH);
    error_code = PG_ERROR_PK_MASK | PG_ERROR_P_MASK;
    goto do_fault_cont;
 do_fault:
    error_code = 0;
 do_fault_cont:
    if (is_user) {
        error_code |= PG_ERROR_U_MASK;
    }
    switch (access_type) {
    case MMU_DATA_LOAD:
        break;
    case MMU_DATA_STORE:
        error_code |= PG_ERROR_W_MASK;
        break;
    case MMU_INST_FETCH:
        if (pg_mode & (PG_MODE_NXE | PG_MODE_SMEP)) {
            error_code |= PG_ERROR_I_D_MASK;
        }
        break;
    }
    *err = (TranslateFault){
        .exception_index = EXCP0E_PAGE,
        .error_code = error_code,
        .cr2 = addr,
    };
    return false;
}

static G_NORETURN void raise_stage2(CPUX86State *env, TranslateFault *err,
                                    uintptr_t retaddr)
{
    uint64_t exit_info_1 = err->error_code;

    switch (err->stage2) {
    case S2_GPT:
        exit_info_1 |= SVM_NPTEXIT_GPT;
        break;
    case S2_GPA:
        exit_info_1 |= SVM_NPTEXIT_GPA;
        break;
    default:
        g_assert_not_reached();
    }

    x86_stq_phys(env_cpu(env),
                 env->vm_vmcb + offsetof(struct vmcb, control.exit_info_2),
                 err->cr2);
    cpu_vmexit(env, SVM_EXIT_NPF, exit_info_1, retaddr);
}

static bool get_physical_address(CPUX86State *env, vaddr addr,
                                 MMUAccessType access_type, int mmu_idx,
                                 TranslateResult *out, TranslateFault *err,
                                 uint64_t ra)
{
    TranslateParams in;
    bool use_stage2 = env->hflags2 & HF2_NPT_MASK;

    in.addr = addr;
    in.access_type = access_type;

    switch (mmu_idx) {
    case MMU_PHYS_IDX:
        break;

    case MMU_NESTED_IDX:
        if (likely(use_stage2)) {
            in.cr3 = env->nested_cr3;
            in.pg_mode = env->nested_pg_mode;
            in.mmu_idx =
                env->nested_pg_mode & PG_MODE_LMA ? MMU_USER64_IDX : MMU_USER32_IDX;
            in.ptw_idx = MMU_PHYS_IDX;

            if (!mmu_translate(env, &in, out, err, ra)) {
                err->stage2 = S2_GPA;
                return false;
            }
            return true;
        }
        break;

    default:
        if (is_mmu_index_32(mmu_idx)) {
            addr = (uint32_t)addr;
        }

        if (likely(env->cr[0] & CR0_PG_MASK || use_stage2)) {
            in.cr3 = env->cr[3];
            in.mmu_idx = mmu_idx;
            in.ptw_idx = use_stage2 ? MMU_NESTED_IDX : MMU_PHYS_IDX;
            in.pg_mode = get_pg_mode(env);

            if (in.pg_mode & PG_MODE_LMA) {
                /* test virtual address sign extension */
                int shift = in.pg_mode & PG_MODE_LA57 ? 56 : 47;
                int64_t sext = (int64_t)addr >> shift;
                if (sext != 0 && sext != -1) {
                    *err = (TranslateFault){
                        .exception_index = EXCP0D_GPF,
                        /* non-canonical #GP doesn't change CR2 */
                        .cr2 = env->cr[2],
                    };
                    return false;
                }
            }
            return mmu_translate(env, &in, out, err, ra);
        }
        break;
    }

    /* No translation needed. */
    out->paddr = addr & x86_get_a20_mask(env);
    out->prot = PAGE_READ | PAGE_WRITE | PAGE_EXEC;
    out->page_size = TARGET_PAGE_SIZE;
    return true;
}

bool x86_cpu_tlb_fill(CPUState *cs, vaddr addr, int size,
                      MMUAccessType access_type, int mmu_idx,
                      bool probe, uintptr_t retaddr)
{
    CPUX86State *env = cpu_env(cs);
    TranslateResult out;
    TranslateFault err;

    if (get_physical_address(env, addr, access_type, mmu_idx, &out, &err,
                             retaddr)) {
        /*
         * Even if 4MB pages, we map only one 4KB page in the cache to
         * avoid filling it too fast.
         */
        assert(out.prot & (1 << access_type));
        tlb_set_page_with_attrs(cs, addr & TARGET_PAGE_MASK,
                                out.paddr & TARGET_PAGE_MASK,
                                cpu_get_mem_attrs(env),
                                out.prot, mmu_idx, out.page_size);
        return true;
    }

    if (probe) {
        /* This will be used if recursing for stage2 translation. */
        env->error_code = err.error_code;
        return false;
    }

    if (err.stage2 != S2_NONE) {
        raise_stage2(env, &err, retaddr);
    }

    if (env->intercept_exceptions & (1 << err.exception_index)) {
        /* cr2 is not modified in case of exceptions */
        x86_stq_phys(cs, env->vm_vmcb +
                     offsetof(struct vmcb, control.exit_info_2),
                     err.cr2);
    } else {
        env->cr[2] = err.cr2;
    }
    raise_exception_err_ra(env, err.exception_index, err.error_code, retaddr);
}

G_NORETURN void x86_cpu_do_unaligned_access(CPUState *cs, vaddr vaddr,
                                            MMUAccessType access_type,
                                            int mmu_idx, uintptr_t retaddr)
{
    X86CPU *cpu = X86_CPU(cs);
    handle_unaligned_access(&cpu->env, vaddr, access_type, retaddr);
}
