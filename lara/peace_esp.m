//
//  peace_esp.m  v5-safe
//  自适应 4KB/16KB 页面、多策略 physmap 扫描、KVA 边界检查
//

#import "peace_esp.h"
#import "remote_objc.h"
#import "TaskRop/RemoteCall.h"
#import "darksword.h"
#import "utils.h"

#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <math.h>
#import <unistd.h>
#import <sys/time.h>
#import <mach/mach.h>
#import <mach/mach_host.h>
#import <UIKit/UIKit.h>

// ============================================================
// 配置
// ============================================================

#define PE_OVERLAY_PROCESS  "SpringBoard"
#define PE_GAME_PROCESS     "ShadowTrackerExtra"
#define PE_MAX_ENEMIES       60
#define PE_DEFAULT_INTERVAL  0.033
#define PE_FAR_CLIP          40000.0f
#define PE_PLAYER_HEIGHT     175.0f
#define PE_MAX_PHYS_RAM      0x200000000ULL

// ============================================================
// 基础类型
// ============================================================

typedef struct { double x, y, width, height; } PE_Rect;
typedef struct { float x, y, z; } PE_Vec3;
typedef struct { float x, y; bool visible; } PE_Vec2S;

typedef struct {
    PE_Vec3 location;
    float   health, healthMax, distance;
    bool    isAI, isDead;
    int     teamID;
    PE_Vec3 top, bottom;
} PE_Enemy;

// ============================================================
// 内核内存读取基础设施
// ============================================================

static uint64_t gPhysBase  = 0;
static uint64_t gGameTTBR0 = 0;
static int     gPageShift  = 0;  // 12=4KB, 14=16KB

// ---- KVA 安全验证 ----
static inline bool pe_is_safe_kva(uint64_t kva) {
    return gPhysBase != 0 && kva >= gPhysBase && kva < gPhysBase + PE_MAX_PHYS_RAM;
}
static inline uint64_t pa2kva(uint64_t pa) { return gPhysBase + pa; }

// ---- 检测页大小 ----
static void pe_detect_page_size(void)
{
    if (gPageShift != 0) return;
    vm_size_t ps = 0;
    if (host_page_size(mach_host_self(), &ps) == KERN_SUCCESS && ps > 0) {
        if (ps >= 16384)      gPageShift = 14;
        else if (ps >= 4096)  gPageShift = 12;
    }
    if (gPageShift == 0) gPageShift = 14; // 默认 16KB
    printf("[PE] page_size=%d shift=%d\n", 1<<gPageShift, gPageShift);
}

// ---- physmap 多策略扫描 ----
static void pe_init_physmap(void)
{
    if (gPhysBase != 0) return;
    pe_detect_page_size();

    // 候选列表（涵盖常见的 iOS 内核 physmap 基址）
    uint64_t candidates[] = {
        0xFFFFFFF800000000ULL,
        0xFFFFFFF000000000ULL,
        0xFFFFFFF400000000ULL,
        0xFFFFFFFC00000000ULL,
        0xFFFFFFFE00000000ULL,
        0xFFFFFFFD00000000ULL,
        0xFFFFFFFA00000000ULL,
        0xFFFFFFF600000000ULL,
        0xFFFFFFF200000000ULL,
        0xFFFFFFF100000000ULL,
        0xFFFFFFF900000000ULL,
        0xFFFFFFFB00000000ULL,
    };
    int nc = sizeof(candidates)/sizeof(candidates[0]);

    for (int i = 0; i < nc; i++) {
        uint64_t base = candidates[i];
        // 验证：读两个相隔 0x1000 的位置，值应不同且非全0/全F
        uint64_t v0 = ds_kread64(base);
        if (v0 == 0 || v0 == 0xFFFFFFFFFFFFFFFFULL) continue;
        uint64_t v1 = ds_kread64(base + 0x1000);
        if (v1 == 0 || v1 == 0xFFFFFFFFFFFFFFFFULL) continue;
        if (v0 == v1) continue; // 同样的值可能不是真实物理内存

        // 额外验证：读更大偏移
        uint64_t v2 = ds_kread64(base + 0x100000);
        if (v2 == 0 || v2 == 0xFFFFFFFFFFFFFFFFULL) continue;

        gPhysBase = base;
        printf("[PE] physmap=0x%llx (cand#%d v0=0x%llx v1=0x%llx v2=0x%llx)\n",
               gPhysBase, i, v0, v1, v2);
        return;
    }

    // 大范围扫描回退
    for (uint64_t probe = 0xFFFFFFF000000000ULL;
         probe < 0xFFFFFFFFF0000000ULL;
         probe += 0x200000000ULL) {
        uint64_t v0 = ds_kread64(probe);
        if (v0 == 0 || v0 == 0xFFFFFFFFFFFFFFFFULL) continue;
        uint64_t v1 = ds_kread64(probe + 0x1000);
        if (v1 == 0 || v1 == 0xFFFFFFFFFFFFFFFFULL || v1 == v0) continue;
        uint64_t v2 = ds_kread64(probe + 0x100000);
        if (v2 == 0 || v2 == 0xFFFFFFFFFFFFFFFFULL) continue;
        gPhysBase = probe;
        printf("[PE] physmap=0x%llx (scan)\n", gPhysBase);
        return;
    }

    // 全部失败
    printf("[PE] *** FATAL: physmap NOT FOUND ***\n");
    gPhysBase = 0;
}

// ---- 游戏 pmap → TTBR0 ----
static bool pe_init_game_pmap(void)
{
    uint64_t proc = procbyname(PE_GAME_PROCESS);
    if (!proc) { printf("[PE] proc not found\n"); return false; }
    uint64_t task = proc_task(proc);
    if (!task) { printf("[PE] task not found\n"); return false; }

    uint64_t vmmap = 0;
    for (int off = 0x10; off <= 0x40; off += 8) {
        uint64_t val = ds_kread64(task + off);
        if (val > 0xFFFFFFF000000000ULL && val < 0xFFFFFFFFFFFFFFFFULL) {
            vmmap = val; printf("[PE] vm_map=0x%llx (task+0x%x)\n", vmmap, off); break;
        }
    }
    if (!vmmap) { printf("[PE] vm_map not found\n"); return false; }

    uint64_t pmap = 0;
    for (int off = 0; off < 0x80; off += 8) {
        uint64_t val = ds_kread64(vmmap + off);
        if (val > 0xFFFFFFF000000000ULL && val < 0xFFFFFFFFFFFFFFFFULL && val != vmmap) {
            uint64_t vfy = ds_kread64(val);
            if (vfy != 0 && vfy != 0xFFFFFFFFFFFFFFFFULL) {
                pmap = val; printf("[PE] pmap=0x%llx (vmmap+0x%x)\n", pmap, off); break;
            }
        }
    }
    if (!pmap) { printf("[PE] pmap not found\n"); return false; }

    for (int off = 0; off < 0x40; off += 8) {
        uint64_t val = ds_kread64(pmap + off);
        if (val > 0x100000000ULL && val < 0x1000000000ULL && (val & 0xFFF) == 0) {
            if (!gPhysBase) continue;
            uint64_t l1_kva = gPhysBase + val;
            if (!pe_is_safe_kva(l1_kva)) continue;
            uint64_t l1e = ds_kread64(l1_kva);
            if (l1e != 0 && l1e != 0xFFFFFFFFFFFFFFFFULL) {
                gGameTTBR0 = val;
                printf("[PE] TTBR0=0x%llx (pmap+0x%x L1[0]=0x%llx)\n", val, off, l1e);
                return true;
            }
        }
    }
    printf("[PE] TTBR0 not found\n");
    return false;
}

// ---- 安全 VA → PA（自适应 4KB/16KB） ----
static uint64_t pe_va_to_pa(uint64_t va)
{
    if (!gGameTTBR0 || !gPhysBase || gPageShift == 0) return 0;

    if (gPageShift == 12) {
        // ---- 4KB: L0(9)→L1(9)→L2(9) ----
        uint64_t l0 = (va >> 30) & 0x1FF;
        uint64_t l1 = (va >> 21) & 0x1FF;
        uint64_t l2 = (va >> 12) & 0x1FF;

        uint64_t l0_kva = gPhysBase + gGameTTBR0 + l0 * 8;
        if (!pe_is_safe_kva(l0_kva)) return 0;
        uint64_t l0e = ds_kread64(l0_kva);
        if (!(l0e & 3)) return 0;
        if (l0e & 2) return (l0e & 0x0000FFFFC0000000ULL) | (va & 0x3FFFFFFF);

        uint64_t l1pa = l0e & 0x0000FFFFFFFFF000ULL;
        if (!l1pa) return 0;
        uint64_t l1_kva = gPhysBase + l1pa + l1 * 8;
        if (!pe_is_safe_kva(l1_kva)) return 0;
        uint64_t l1e = ds_kread64(l1_kva);
        if (!(l1e & 3)) return 0;
        if (l1e & 2) return (l1e & 0x0000FFFFFE000000ULL) | (va & 0x1FFFFF);

        uint64_t l2pa = l1e & 0x0000FFFFFFFFF000ULL;
        if (!l2pa) return 0;
        uint64_t l2_kva = gPhysBase + l2pa + l2 * 8;
        if (!pe_is_safe_kva(l2_kva)) return 0;
        uint64_t l2e = ds_kread64(l2_kva);
        if (!(l2e & 3)) return 0;
        uint64_t pa = (l2e & 0x0000FFFFFFFFF000ULL) | (va & 0xFFF);
        if ((pa & ~0xFFFULL) >= PE_MAX_PHYS_RAM) return 0;
        return pa;

    } else {
        // ---- 16KB: L1(12)→L2(11)→L3(11) ----
        uint64_t l1 = (va >> 36) & 0xFFF;
        uint64_t l2 = (va >> 25) & 0x7FF;
        uint64_t l3 = (va >> 14) & 0x7FF;

        uint64_t l1_kva = gPhysBase + gGameTTBR0 + l1 * 8;
        if (!pe_is_safe_kva(l1_kva)) return 0;
        uint64_t l1e = ds_kread64(l1_kva);
        if (!(l1e & 3)) return 0;
        if (l1e & 2) {
            uint64_t pa = (l1e & 0x0000FFFF80000000ULL) | (va & 0xFFFFFFFFFULL);
            if ((pa & ~0x3FFFULL) >= PE_MAX_PHYS_RAM) return 0;
            return pa;
        }

        uint64_t l2pa = l1e & 0x0000FFFFFFFFC000ULL;
        if (!l2pa) return 0;
        uint64_t l2_kva = gPhysBase + l2pa + l2 * 8;
        if (!pe_is_safe_kva(l2_kva)) return 0;
        uint64_t l2e = ds_kread64(l2_kva);
        if (!(l2e & 3)) return 0;
        if (l2e & 2) {
            uint64_t pa = (l2e & 0x0000FFFFFFFE0000ULL) | (va & 0x1FFFFFF);
            if ((pa & ~0x3FFFULL) >= PE_MAX_PHYS_RAM) return 0;
            return pa;
        }

        uint64_t l3pa = l2e & 0x0000FFFFFFFFC000ULL;
        if (!l3pa) return 0;
        uint64_t l3_kva = gPhysBase + l3pa + l3 * 8;
        if (!pe_is_safe_kva(l3_kva)) return 0;
        uint64_t l3e = ds_kread64(l3_kva);
        if (!(l3e & 3)) return 0;
        uint64_t pa = (l3e & 0x0000FFFFFFFFC000ULL) | (va & 0x3FFF);
        if ((pa & ~0x3FFFULL) >= PE_MAX_PHYS_RAM) return 0;
        return pa;
    }
}

// ---- 内核读原语（边界检查 + 回退 0） ----
static uint64_t kread64(uint64_t va) {
    uint64_t pa = pe_va_to_pa(va);
    if (!pa) return 0;
    uint64_t kva = pa2kva(pa);
    if (!pe_is_safe_kva(kva)) return 0;
    return ds_kread64(kva);
}
static uint32_t kread32(uint64_t va) {
    uint64_t pa = pe_va_to_pa(va);
    if (!pa) return 0;
    uint64_t kva = pa2kva(pa);
    if (!pe_is_safe_kva(kva)) return 0;
    return ds_kread32(kva);
}
static bool kreadbuf(uint64_t va, void *out, size_t sz) {
    if (sz > 4096) return false;
    uint64_t pa = pe_va_to_pa(va);
    if (!pa) return false;
    uint64_t off = va & 0xFFF;
    uint64_t kva = pa2kva(pa + off);
    if (!pe_is_safe_kva(kva)) return false;
    size_t avail = (size_t)((1ULL << gPageShift) - (size_t)off);
    if (avail < sz) {
        uint64_t pa2 = pe_va_to_pa(va + (uint64_t)avail);
        if (!pa2) return false;
        uint64_t kva2 = pa2kva(pa2);
        if (!pe_is_safe_kva(kva2)) return false;
        ds_kread(kva, out, avail);
        ds_kread(kva2, (char *)out + avail, sz - avail);
        return true;
    }
    ds_kread(kva, out, sz);
    return true;
}

// ============================================================
// 全局状态
// ============================================================

static bool     gEnabled=true, gOverlayReady=false, gGameOK=false;
static uint64_t gOverlayWin=0, gBox[PE_MAX_ENEMIES], gName[PE_MAX_ENEMIES], gDist[PE_MAX_ENEMIES];
static double   gSW=0,gSH=0,gMs=0;
static int      gVis=0,gMyTeam=-1;
static uint64_t gFrames=0,gGameBase=0;
static PE_Vec3  gMyPos={0};

// ============================================================
// 前向声明
// ============================================================

static bool pe_overlay_create(void);
static void pe_overlay_destroy(void);
static uint64_t pe_ns(const char *s);
static void pe_setrect(uint64_t obj, double x, double y, double w, double h);

// ============================================================
// 辅助
// ============================================================

static uint64_t pe_ns(const char *s) {
    if (!s) s="";
    static uint64_t cls=0,al=0,il=0;
    if (!cls) { cls=r_class("NSString"); al=r_sel("alloc"); il=r_sel("initWithUTF8String:"); }
    if (!r_is_objc_ptr(cls)||!al||!il) return 0;
    uint64_t buf=r_alloc_str(s); if (!buf) return 0;
    uint64_t o=r_msg(cls,al,0,0,0,0);
    uint64_t r=r_is_objc_ptr(o)?r_msg(o,il,buf,0,0,0):0;
    r_free(buf); return r;
}

static void pe_setrect(uint64_t obj, double x, double y, double w, double h) {
    if (!r_is_objc_ptr(obj)) return;
    PE_Rect rt={x,y,w,h};
    r_msg2_main_raw(obj,"setFrame:",&rt,sizeof(rt),NULL,0,NULL,0,NULL,0);
}

// ============================================================
// 偏移（需随游戏版本更新）
// ============================================================

enum {
    O_GWORLD=0xF1CD938, O_PERSISTLEVEL=0xB0, O_ACTORS=0xA0, O_ACTORCNT=0xA8,
    O_NETDRIVER=0xB8, O_SERVCONN=0x88, O_LOCALPC=0x30, O_PAWN=0x3438,
    O_CAMMGR=0x658, O_CAMCACHE=0x640, O_POV=0x13A0,
    O_ROOTCOMP=0x268, O_LOC=0x200, O_HP=0xFD8, O_BDEAD=0x1058, O_TEAM=0xB68, O_AI=0xB84,
};

// ============================================================
// 第 1 层：游戏内存
// ============================================================

static bool pe_init_game(void)
{
    pe_init_physmap();
    if (!gPhysBase) { printf("[PE] physmap fail, game init aborted\n"); return false; }
    if (!pe_init_game_pmap()) return false;

    uint64_t probe=0x100000000ULL;
    for (int i=0;i<20000;i++) {
        uint64_t pa=pe_va_to_pa(probe);
        if (pa) {
            uint64_t kva = pa2kva(pa);
            if (!pe_is_safe_kva(kva)) { probe+=0x4000; continue; }
            uint32_t m=ds_kread32(kva);
            if (m==0xFEEDFACF||m==0xCFFAEDFE) { gGameBase=probe; printf("[PE] base=0x%llx iter=%d\n",gGameBase,i); break; }
        }
        probe+=0x4000;
    }
    if (!gGameBase) { gGameBase=0x100000000ULL; printf("[PE] base fallback\n"); }
    uint64_t gw=kread64(gGameBase+O_GWORLD);
    printf("[PE] GWorld=0x%llx\n",gw);
    gGameOK=(gw>0x100000000ULL&&gw<0x800000000ULL);
    return true;
}

static uint64_t gw(void) { return gGameOK?kread64(gGameBase+O_GWORLD):0; }

static uint64_t chain(uint64_t base, const uint64_t *offs, int n) {
    uint64_t a=base;
    for (int i=0;i<n;i++) { if (!a) return 0; a=kread64(a+offs[i]); }
    return a;
}

static bool pe_myinfo(void) {
    uint64_t g=gw(); if (!g) return false;
    uint64_t ch[]={O_NETDRIVER,O_SERVCONN,O_LOCALPC};
    uint64_t pc=chain(g,ch,3); if (!pc) return false;
    gMyTeam=(int)kread32(pc+O_TEAM);
    uint64_t pawn=kread64(pc+O_PAWN); if (!pawn) return false;
    uint64_t rc=kread64(pawn+O_ROOTCOMP); if (!rc) return false;
    return kreadbuf(rc+O_LOC,&gMyPos,sizeof(gMyPos));
}

static bool pe_vp(float out[16]) {
    uint64_t g=gw(); if (!g) return false;
    uint64_t ch[]={O_NETDRIVER,O_SERVCONN,O_LOCALPC,O_CAMMGR,O_CAMCACHE};
    uint64_t c=chain(g,ch,5); if (!c) return false;
    uint64_t pov=c+O_POV;
    if (!kreadbuf(pov+0x1A0,out,64)) return false;
    if (out[12]==0&&out[13]==0&&out[14]==0&&out[15]==0) return false;
    return true;
}

static int pe_actors(PE_Enemy *out, int max) {
    uint64_t g=gw(); if (!g) return 0;
    uint64_t lv=kread64(g+O_PERSISTLEVEL); if (!lv) return 0;
    uint64_t arr=kread64(lv+O_ACTORS);
    int cnt=(int)kread32(lv+O_ACTORCNT);
    if (!arr||cnt<=0||cnt>2000) return 0;
    int w=0;
    for (int i=0;i<cnt&&w<max;i++) {
        uint64_t a=kread64(arr+(uint64_t)i*8); if (!a) continue;
        if ((int)kread32(a+O_TEAM)==gMyTeam&&gMyTeam!=-1) continue;
        if (kread32(a+O_BDEAD)&0xFF) continue;
        uint64_t rc=kread64(a+O_ROOTCOMP); if (!rc) continue;
        PE_Vec3 loc; if (!kreadbuf(rc+O_LOC,&loc,sizeof(loc))) continue;
        float hp; uint32_t hr=kread32(a+O_HP); memcpy(&hp,&hr,4); if (hp<=0) continue;
        float dx=loc.x-gMyPos.x,dy=loc.y-gMyPos.y,dz=loc.z-gMyPos.z;
        float dist=sqrtf(dx*dx+dy*dy+dz*dz); if (dist>PE_FAR_CLIP) continue;
        PE_Enemy *e=&out[w];
        e->location=loc; e->health=hp; e->healthMax=100; e->distance=dist;
        e->isAI=(kread32(a+O_AI)&0xFF)!=0; e->isDead=false; e->teamID=(int)kread32(a+O_TEAM);
        e->bottom=loc; e->top=loc; e->top.z+=PE_PLAYER_HEIGHT;
        w++;
    }
    return w;
}

// ============================================================
// 第 2 层：WorldToScreen
// ============================================================

static PE_Vec2S w2s(PE_Vec3 w, const float vp[16], double sw, double sh) {
    PE_Vec2S r={0,0,false};
    float w4=vp[3]*w.x+vp[7]*w.y+vp[11]*w.z+vp[15];
    if (w4<0.01f) return r;
    r.x=(float)((vp[0]*w.x+vp[4]*w.y+vp[8]*w.z+vp[12])/w4*0.5+0.5)*sw;
    r.y=(float)(1.0-(vp[1]*w.x+vp[5]*w.y+vp[9]*w.z+vp[13])/w4*0.5)*sh;
    r.visible=true; return r;
}

// ============================================================
// 第 3 层：SpringBoard Overlay
// ============================================================

static void pe_overlay_destroy(void) {
    if (r_is_objc_ptr(gOverlayWin)) r_msg2_main(gOverlayWin,"setHidden:",1,0,0,0);
    for (int i=0;i<PE_MAX_ENEMIES;i++) {
        if (r_is_objc_ptr(gBox[i])) { r_msg2_main(gBox[i],"removeFromSuperview",0,0,0,0); gBox[i]=0; }
        if (r_is_objc_ptr(gName[i])) { r_msg2_main(gName[i],"removeFromSuperview",0,0,0,0); gName[i]=0; }
        if (r_is_objc_ptr(gDist[i])) { r_msg2_main(gDist[i],"removeFromSuperview",0,0,0,0); gDist[i]=0; }
    }
    gOverlayWin=0; gOverlayReady=false;
}

static bool pe_overlay_create(void) {
    CGRect sb=[UIScreen mainScreen].bounds; gSW=sb.size.width; gSH=sb.size.height;
    printf("[PE] screen %.0fx%.0f\n",gSW,gSH);
    uint64_t app=r_msg2_main(r_class("UIApplication"),"sharedApplication",0,0,0,0);
    if (!r_is_objc_ptr(app)) { printf("[PE] app nil\n"); return false; }
    uint64_t scs=r_msg2_main(app,"connectedScenes",0,0,0,0);
    uint64_t sn=r_msg2_main(scs,"anyObject",0,0,0,0);
    if (!r_is_objc_ptr(sn)) { printf("[PE] scene nil\n"); return false; }
    uint64_t win=r_msg2_main(r_msg2_main(r_class("UIWindow"),"alloc",0,0,0,0),"initWithWindowScene:",sn,0,0,0);
    if (!r_is_objc_ptr(win)) { printf("[PE] win nil\n"); return false; }
    gOverlayWin=win;
    double wl=999999.0;
    r_msg2_main_raw(win,"setWindowLevel:",&wl,sizeof(wl),NULL,0,NULL,0,NULL,0);
    r_msg2_main(win,"setUserInteractionEnabled:",0,0,0,0);
    uint64_t uc=r_class("UIColor"), cl=r_msg2_main(uc,"clearColor",0,0,0,0);
    r_msg2_main(win,"setBackgroundColor:",cl,0,0,0);
    PE_Rect fr={0,0,gSW,gSH}; r_msg2_main_raw(win,"setFrame:",&fr,sizeof(fr),NULL,0,NULL,0,NULL,0);
    uint64_t uv=r_class("UIView"), ul=r_class("UILabel"), uf=r_class("UIFont");
    if (!r_is_objc_ptr(uv)||!r_is_objc_ptr(ul)) { pe_overlay_destroy(); return false; }
    double fs=11.0,wt=0.0;
    uint64_t font=r_msg2_main_raw(uf,"systemFontOfSize:weight:",&fs,sizeof(fs),&wt,sizeof(wt),NULL,0,NULL,0);
    if (!r_is_objc_ptr(font)) font=r_msg2_main_raw(uf,"systemFontOfSize:",&fs,sizeof(fs),NULL,0,NULL,0,NULL,0);
    uint64_t gc=0,wc=0;
    if (r_is_objc_ptr(uc)) {
        uint64_t gn=r_msg2_main(uc,"greenColor",0,0,0,0), wh=r_msg2_main(uc,"whiteColor",0,0,0,0);
        if (r_is_objc_ptr(gn)) gc=r_msg2_main(gn,"CGColor",0,0,0,0);
        if (r_is_objc_ptr(wh)) wc=wh;
    }
    for (int i=0;i<PE_MAX_ENEMIES;i++) {
        { uint64_t bx=r_msg2_main(r_msg2_main(uv,"alloc",0,0,0,0),"init",0,0,0,0);
          if (r_is_objc_ptr(bx)) { r_msg2_main(bx,"setBackgroundColor:",cl,0,0,0);
              uint64_t ly=r_msg2_main(bx,"layer",0,0,0,0);
              if (r_is_objc_ptr(ly)) { double bw=2.0; r_msg2_main_raw(ly,"setBorderWidth:",&bw,sizeof(bw),NULL,0,NULL,0,NULL,0);
                  if (r_is_objc_ptr(gc)) r_msg2_main(ly,"setBorderColor:",gc,0,0,0); }
              r_msg2_main(bx,"setHidden:",1,0,0,0); r_msg2_main(win,"addSubview:",bx,0,0,0); } gBox[i]=bx; }
        { uint64_t lb=r_msg2_main(r_msg2_main(ul,"alloc",0,0,0,0),"init",0,0,0,0);
          if (r_is_objc_ptr(lb)) { r_msg2_main(lb,"setTextAlignment:",1,0,0,0); r_msg2_main(lb,"setNumberOfLines:",1,0,0,0);
              if (r_is_objc_ptr(font)) r_msg2_main(lb,"setFont:",font,0,0,0);
              if (r_is_objc_ptr(wc)) r_msg2_main(lb,"setTextColor:",wc,0,0,0);
              r_msg2_main(lb,"setBackgroundColor:",cl,0,0,0); r_msg2_main(lb,"setHidden:",1,0,0,0);
              r_msg2_main(win,"addSubview:",lb,0,0,0); } gName[i]=lb; }
        { uint64_t lb=r_msg2_main(r_msg2_main(ul,"alloc",0,0,0,0),"init",0,0,0,0);
          if (r_is_objc_ptr(lb)) { r_msg2_main(lb,"setTextAlignment:",1,0,0,0); r_msg2_main(lb,"setNumberOfLines:",1,0,0,0);
              if (r_is_objc_ptr(font)) r_msg2_main(lb,"setFont:",font,0,0,0);
              if (r_is_objc_ptr(wc)) r_msg2_main(lb,"setTextColor:",wc,0,0,0);
              r_msg2_main(lb,"setBackgroundColor:",cl,0,0,0); r_msg2_main(lb,"setHidden:",1,0,0,0);
              r_msg2_main(win,"addSubview:",lb,0,0,0); } gDist[i]=lb; }
    }
    r_msg2_main(win,"setHidden:",0,0,0,0);
    printf("[PE] overlay %dx%d %d slots\n",(int)gSW,(int)gSH,PE_MAX_ENEMIES);
    gOverlayReady=true; return true;
}

// ============================================================
// 第 4 层：更新 views
// ============================================================

static void pe_box(int i, PE_Rect r, bool v) {
    if (i<0||i>=PE_MAX_ENEMIES) return;
    uint64_t bx=gBox[i]; if (!r_is_objc_ptr(bx)) return;
    if (!v) { r_msg2_main(bx,"setHidden:",1,0,0,0); return; }
    pe_setrect(bx,r.x,r.y,r.width,r.height);
    double a=0.85; r_msg2_main_raw(bx,"setAlpha:",&a,sizeof(a),NULL,0,NULL,0,NULL,0);
    r_msg2_main(bx,"setHidden:",0,0,0,0);
}

static void pe_lbl(uint64_t lb, const char *t, PE_Rect r, bool v) {
    if (!r_is_objc_ptr(lb)) return;
    if (!v||!t) { r_msg2_main(lb,"setHidden:",1,0,0,0); return; }
    uint64_t ns=pe_ns(t);
    if (r_is_objc_ptr(ns)) {
        r_msg2_main(lb,"setText:",ns,0,0,0);
        pe_setrect(lb,r.x,r.y,r.width,r.height);
        r_msg2_main(lb,"setHidden:",0,0,0,0);
        r_dlsym_call(R_TIMEOUT,"CFRelease",ns,0,0,0,0,0,0,0);
    }
}

// ============================================================
// 第 5 层：帧
// ============================================================

void peace_esp_tick(void) {
    if (!gOverlayReady||!gEnabled||!gGameOK) return;
    struct timeval t0,t1; gettimeofday(&t0,NULL);
    if (!pe_myinfo()) return;
    float vp[16]; if (!pe_vp(vp)) return;
    PE_Enemy es[PE_MAX_ENEMIES]; int n=pe_actors(es,PE_MAX_ENEMIES);
    int vi=0;
    for (int i=0;i<n&&vi<PE_MAX_ENEMIES;i++) {
        PE_Enemy *e=&es[i];
        PE_Vec2S tp=w2s(e->top,vp,gSW,gSH), bt=w2s(e->bottom,vp,gSW,gSH);
        if (!tp.visible||!bt.visible) continue;
        float h=(float)fabs(bt.y-tp.y), w=h*0.4f, x=tp.x-w*0.5f, y=tp.y;
        if (x+w<0||x>gSW||y+h<0||y>gSH) continue;
        PE_Rect br={x,y,w,h}; pe_box(vi,br,true);
        char ns[64]; snprintf(ns,sizeof(ns),"%s",e->isAI?"BOT":"Player");
        pe_lbl(gName[vi],ns,(PE_Rect){x-10,y-18,w+20,16},true);
        char ds[32]; snprintf(ds,sizeof(ds),"%.0fm",e->distance/100.0f);
        pe_lbl(gDist[vi],ds,(PE_Rect){x-10,y+h+2,w+20,16},true);
        vi++;
    }
    for (int i=vi;i<PE_MAX_ENEMIES;i++) {
        pe_box(i,(PE_Rect){0},false);
        pe_lbl(gName[i],NULL,(PE_Rect){0},false);
        pe_lbl(gDist[i],NULL,(PE_Rect){0},false);
    }
    gettimeofday(&t1,NULL);
    gMs=(t1.tv_sec-t0.tv_sec)*1000.0+(t1.tv_usec-t0.tv_usec)/1000.0;
    gVis=vi; gFrames++;
}

// ============================================================
// 生命周期
// ============================================================

bool peace_esp_init(void) {
    printf("[PE] === v5-safe (4KB/16KB adaptive) ===\n");
    if (!ds_is_ready()) { printf("[PE] ds not ready\n"); return false; }
    if (!pe_init_game()) { printf("[PE] game fail\n"); return false; }
    printf("[PE] connect SB...\n");
    if (init_remote_call(PE_OVERLAY_PROCESS,false)!=0) { printf("[PE] SB fail\n"); return false; }
    r_settle_us(1500);
    if (!pe_overlay_create()) { printf("[PE] overlay fail\n"); destroy_remote_call(); return false; }
    printf("[PE] init OK\n"); return true;
}

void peace_esp_shutdown(void) {
    gEnabled=false;
    if (gOverlayReady) pe_overlay_destroy();
    destroy_remote_call();
    memset(gBox,0,sizeof(gBox)); memset(gName,0,sizeof(gName)); memset(gDist,0,sizeof(gDist));
    gOverlayWin=0; gGameOK=false; gFrames=0; gGameTTBR0=0; gPhysBase=0; gPageShift=0;
    printf("[PE] shutdown\n");
}

void peace_esp_run(double iv) {
    if (iv<=0) iv=PE_DEFAULT_INTERVAL;
    printf("[PE] loop %.1fms\n",iv*1000);
    while (gEnabled&&gOverlayReady) { peace_esp_tick(); usleep((useconds_t)(iv*1000000)); }
    printf("[PE] loop exit\n");
}

void peace_esp_set_enabled(bool e) {
    gEnabled=e;
    if (!e&&r_is_objc_ptr(gOverlayWin)) r_msg2_main(gOverlayWin,"setHidden:",1,0,0,0);
    else if (e&&r_is_objc_ptr(gOverlayWin)) r_msg2_main(gOverlayWin,"setHidden:",0,0,0,0);
}
bool peace_esp_is_enabled(void) { return gEnabled; }
void peace_esp_dump_stats(void) {
    printf("[PE] f=%llu vis=%d %.1fms en=%d ov=%d gm=%d ps=%d ttbr0=0x%llx phys=0x%llx\n",
           gFrames,gVis,gMs,gEnabled,gOverlayReady,gGameOK,1<<gPageShift,gGameTTBR0,gPhysBase);
}
