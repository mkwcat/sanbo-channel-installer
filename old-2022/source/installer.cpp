#include "installer.h"
#include <gctypes.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#include <ogc/cache.h>
#include <ogc/es.h>
#include <ogc/ipc.h>
#include <ogc/isfs.h>
#include <ogc/machine/processor.h>
#include <ogc/system.h>
#pragma GCC diagnostic pop
#ifdef CINS_CALC_SHA1
#include "sha1.h"
#endif

#define CINS_DEBUG

#ifdef CINS_DEBUG
#define CINS_Log(...) printf("CINS: " __VA_ARGS__)
#else
#define CINS_Log(...)
#endif

#define CINS_STAGE_INIT 1
#define CINS_STAGE_TICKET 2
#define CINS_STAGE_TMD 3
#define CINS_STAGE_CONTENT 4
#define CINS_STAGE_FINAL 5
#define CINS_STAGE_FINAL_DATA 6
#define CINS_STAGE_DELETE_TIK 7
#define CINS_STAGE_DELETE_TITLE 8
#define CINS_STAGE_DELETE_KEEP 9

#define CINS_TYPE_SYSTEM 0x00000001
#define CINS_TYPE_GAME 0x00010000
#define CINS_TYPE_CHANNEL 0x00010001
#define CINS_TYPE_SYSCHANNEL 0x00010002
#define CINS_TYPE_GAMEWITHCHANNEL 0x00010004
#define CINS_TYPE_DLC 0x00010005
#define CINS_TYPE_HIDDEN 0x00010008

#define CINS_REGION_JP 0
#define CINS_REGION_US 1
#define CINS_REGION_EU 2
#define CINS_REGION_FREE 3
#define CINS_REGION_KR 4

#define CINS_ACCESS_HARDWARE 1
#define CINS_ACCESS_DVDVIDEO 2

#define IOS_SUCCESS 0
#define IOS_EEXIST -2
#define IOS_ENOENT -6
#define ISFS_EEXIST -105
#define ISFS_ENOENT -106

#define IOS_ERROR(err) ((err) < 0 ? (err) : (-4))

#define CINS_TMD_ISSUER "Kevin-CA00000001-CP00000004"
#define CINS_TICKET_ISSUER "Kevin-CA00000001-XS00000003"

#define CINS_INSTALL_PATH "/tmp/install"
#define CINS_TICKET_PATH CINS_INSTALL_PATH "/ticket.tik"
#define CINS_TMD_PATH CINS_INSTALL_PATH "/title.tmd"

//#define CINS_TICKET_COMMENT "CactusPresentsCodeByThwomp"

#define CINS_ID_HI ((u32)(CINS_TITLEID >> 32))
#define CINS_ID_LO ((u32)(CINS_TITLEID & 0xFFFFFFFF))

#define CINS_TRY(c)                                                            \
    if ((ret = (c)) < 0)                                                       \
        do                                                                     \
        {                                                                      \
            CINS_Log("'%s' failed with result: %d\n", #c, ret);                \
            goto error;                                                        \
    } while (0)

static const u8 cidxMask[] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0,
    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,
    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,
    0,    0,    0,    0,    0,    0,    0,    0,    0};

static const u8 ratings[] = {0x80, 0x00, 0x03, 0x03, 0x04, 0x03, 0x00, 0x80,
                             0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00};

#ifndef CINS_CALC_SHA1
static const u32 emptyHash[] = {0, 0, 0, 0, 0};
#endif

s32 uidSysFd = -1;

static bool isDolphin()
{
    // Check for /dev/dolphin
    s32 fd = IOS_Open("/dev/dolphin", 0);
    if (fd >= 0)
    {
        IOS_Close(fd);
        return true;
    }

    // Or on an older version of dolphin, /dev/sha wouldn't exist.
    if ((fd = IOS_Open("/dev/sha", 0)) == -106)
    {
        return true;
    }

    if (fd >= 0)
    {
        IOS_Close(fd);
    }
    return false;
}

static void SafeFlushRange(const void* data, u32 len)
{
    // The IPC function flushes the cache here on PPC, and then IOS invalidates
    // its own cache.
    // Note: Neither libogc or IOS check for the invalid fd before they do what
    // we want, but libogc _could_ change. Keep an eye on this.
    IOS_Write(-1, data, len);
}

// Performs an IOS exploit and branches to the entrypoint in system mode.
//
// Exploit summary:
// - IOS does not check validation of vectors with length 0.
// - All memory regions mapped as readable are executable (ARMv5 has no
//   'no execute' flag).
// - NULL/0 points to the beginning of MEM1.
// - The /dev/sha resource manager, part of IOSC, runs in system mode.
// - It's obvious basically none of the code was audited at all.
//
// IOCTL 0 (SHA1_Init) writes to the context vector (1) without checking the
// length at all. Two of the 32-bit values it initializes are zero.
//
// Common approach: Point the context vector to the LR on the stack and then
// take control after return.
// A much more stable approach taken here: Overwrite the PC of the idle thread,
// which should always have its context start at 0xFFFE0000 in memory (across
// IOS versions).
static s32 cinsIOSExploit(u32 entrypoint)
{
    s32 fd = IOS_Open("/dev/sha", 0);
    if (fd < 0)
        return fd;

    CINS_Log("Exploit: Setting up MEM1\n");
    u32* mem1 = (u32*)0x80000000;
    mem1[0] = 0x4903468D; // ldr r1, =0x10100000; mov sp, r1;
    mem1[1] = 0x49034788; // ldr r1, =entrypoint; blx r1;
    /* Overwrite reserved handler to loop infinitely */
    mem1[2] = 0x49036209; // ldr r1, =0xFFFF0014; str r1, [r1, #0x20];
    mem1[3] = 0x47080000; // bx r1
    mem1[4] = 0x10100000; // temporary stack
    mem1[5] = entrypoint;
    mem1[6] = 0xFFFF0014; // reserved handler

    ioctlv vec[4] ATTRIBUTE_ALIGN(32);
    vec[0].data = NULL;
    vec[0].len = 0;
    vec[1].data = (void*)0xFFFE0028;
    vec[1].len = 0;
    // Unused vector utilized for cache safety
    vec[2].data = (void*)0x80000000;
    vec[2].len = 32;

    CINS_Log("Exploit: Doing exploit call\n");
    s32 ret = IOS_Ioctlv(fd, 0, 1, 2, vec);

    IOS_Close(fd);
    return ret;
}

enum class SC
{
    IOS_SetUid = 0x2B,
    IOS_InvalidateDCache = 0x3F,
    IOS_FlushDCache = 0x40,
};

constexpr u32 syscall(SC id)
{
    return 0xE6000010 | static_cast<u8>(id) << 5;
}

u32 s_armCode[] = {
    /* 0x00 */ 0xEA000000, // b       0x8
    /* 0x04 */ 0x00000000, // MESSAGE_VALUE
    // Set PPC UID to root
    /* 0x08 */ 0xE3A0000F, // mov     r0, #15
    /* 0x0C */ 0xE3A01000, // mov     r1, #0
    /* 0x10 */ syscall(SC::IOS_SetUid),
    // Send response to PPC
    /* 0x14 */ 0xE24F0018, // adr     r0, MESSAGE_VALUE
    /* 0x18 */ 0xE3A01001, // mov     r1, #1
    /* 0x1C */ 0xE5801000, // str     r1, [r0]
    // Flush the response to main memory
    /* 0x20 */ 0xE3A01004, // mov     r1, #4
    /* 0x24 */ syscall(SC::IOS_FlushDCache),
    // Wait for response back from PPC
    // loop_start:
    /* 0x28 */ 0xE24F002C, // adr     r0, MESSAGE_VALUE
    /* 0x2C */ 0xE5902000, // ldr     r2, [r0]
    /* 0x30 */ 0xE3520002, // cmp     r2, #2
    /* 0x34 */ 0x0A000001, // beq     loop_break
    /* 0x38 */ syscall(SC::IOS_InvalidateDCache),
    /* 0x3C */ 0xEAFFFFF9, // b       loop_start
    // loop_break:
    // Reset PPC UID back to 15
    /* 0x40 */ 0xE3A0000F, // mov     r0, #15
    /* 0x44 */ 0xE3A0100F, // mov     r1, #15
    /* 0x48 */ syscall(SC::IOS_SetUid),
    /* 0x4C */ 0xE12FFF1E, // bx      lr
};

// Performs an IOS exploit and opens /dev/fs and /sys/uid.sys under PID 0.
static s32 cinsOpenPrivilegedFS()
{
    s32 ret;
    auto readMsgVal = []() -> u32 {
        return read32(reinterpret_cast<u32>(&s_armCode[1]));
    };
    auto writeMsgVal = [](u32 value) {
        write32(reinterpret_cast<u32>(&s_armCode[1]), value);
    };

    printf("isDolphin: %d\n", isDolphin());

    // If we're on Dolphin, we can skip the exploit
    if (!isDolphin())
    {
        // To make sure it's not in the PPC cache
        SafeFlushRange(reinterpret_cast<const void*>(s_armCode),
                       sizeof(s_armCode));

        ret = cinsIOSExploit(reinterpret_cast<u32>(s_armCode) & ~0xC0000000);
        if (ret < 0)
        {
            // IOS_Ioctlv should never return an error if the exploit succeeded
            CINS_Log("IOS Exploit failed: %d\n", ret);
            return false;
        }

        // TODO: timeout
        while (readMsgVal() != 1)
        {
            usleep(100);
        }

        CINS_Log("Received completed message from IOS\n");
    }

    ISFS_Deinitialize();
    ret = ISFS_Initialize();
    if (ret < 0)
    {
        CINS_Log("Failed to reinitialize ISFS: %d\n", ret);
    }

    if (ret >= 0)
    {
        uidSysFd = ISFS_Open("/sys/uid.sys", ISFS_OPEN_RW);
        if (ret < 0)
        {
            CINS_Log("Failed to open uid.sys: %d\n", uidSysFd);
        }
    }

    if (!isDolphin())
    {
        CINS_Log("Sending message back to IOS\n");
        writeMsgVal(2);
    }

    if (ret < 0)
    {
        // Attempt to reinitialize ISFS again because we failed
        ISFS_Deinitialize();
        ISFS_Initialize();
    }

    return ret;
}

typedef struct
{
    u64 titleID;
    u32 uid;
} ATTRIBUTE_PACKED titleUid;

static inline u32 cinsFindUID(u64 titleID, titleUid* uids, u32 cnt)
{
    for (u32 i = 0; i < cnt; i++)
        if (uids[i].titleID == titleID)
            return uids[i].uid;
    return 0;
}

static s32 cinsUidSysAddUID(u64 titleID, s32 fd, titleUid** p_uids)
{
    fstats stat ATTRIBUTE_ALIGN(32);

    s32 ret = ISFS_GetFileStats(fd, &stat);
    if (ret != IOS_SUCCESS)
    {
        CINS_Log("Failed to get uid.sys stats: %d\n", ret);
        return IOS_ERROR(ret);
    }

    const u32 cnt = stat.file_length / sizeof(titleUid);
    if (cnt * sizeof(titleUid) != stat.file_length || cnt == 0)
    {
        CINS_Log("Invalid uid.sys\n");
        return -500;
    }

    titleUid* uids = (titleUid*)memalign(32, cnt * sizeof(titleUid));
    if (uids == NULL)
    {
        CINS_Log("cinsUIDSearch: malloc fail\n");
        return -501;
    }
    *p_uids = uids;

    ret = ISFS_Read(fd, uids, cnt * sizeof(titleUid));
    if (ret != cnt * sizeof(titleUid))
    {
        CINS_Log("Failed to read uid.sys: %d\n", ret);
        return -502;
    }

    u32 uid = cinsFindUID(titleID, uids, cnt);
    if (uid != 0)
    {
        CINS_Log("Found UID for title: %04X\n", uid);
        return uid;
    }

    uid = uids[cnt - 1].uid + 1;
    titleUid entry = {titleID, uid};

    ret = ISFS_Write(fd, (void*)&entry, sizeof(titleUid));
    if (ret != sizeof(titleUid))
    {
        CINS_Log("Failed to write new uid: %d\n", ret);
        return -503;
    }

    CINS_Log("Wrote new UID for title: %04X\n", uid);
    return uid;
}

s32 CINS_AddUID(u64 titleID)
{
    titleUid* uids = NULL;
    const s32 ret = cinsUidSysAddUID(titleID, uidSysFd, &uids);

    if (uids != NULL)
        free(uids);
    return ret;
}

s32 CINS_Install(CINS_Content* contents, u16 numContents, u16 bootIndex)
{
    s32 ret, fd = -1, stage, i;
    char path[64], pathd[64], titlePath[64], ticketPath[64];
    sig_rsa2048 sig ATTRIBUTE_ALIGN(32);
    tmd* meta = NULL;

    CINS_Log("Starting install\n");

    stage = CINS_STAGE_INIT;
    {
        CINS_TRY(cinsOpenPrivilegedFS());

        /* Recreate the temporary install path if it already exists. */
        ret = ISFS_CreateDir(CINS_INSTALL_PATH, 0, 3, 3, 0);
        if (ret < 0)
        {
            if (ret != IOS_EEXIST && ret != ISFS_EEXIST)
                goto error;
            CINS_TRY(ISFS_Delete(CINS_INSTALL_PATH));
            CINS_TRY(ISFS_CreateDir(CINS_INSTALL_PATH, 0, 3, 3, 0));
        }

        /* Signature doesn't matter because we're not installing using ES. You
         * could put virtually anything here, it only checks on install. */
        memset((void*)&sig, 0, sizeof(sig));
        sig.type = ES_SIG_RSA2048;
    }

    stage = CINS_STAGE_TICKET;
    {
        tik ticket ATTRIBUTE_ALIGN(32);

        memset((void*)&ticket, 0, sizeof(ticket));

        /* For some reason, you can't rename files themselves. ISFS_Rename only
         * allows you to move them to other directories. */
        snprintf(ticketPath, 64, CINS_INSTALL_PATH "/%08x.tik", CINS_ID_LO);

        CINS_TRY(ISFS_CreateFile(ticketPath, 0, 3, 3, 3));
        CINS_TRY(fd = ISFS_Open(ticketPath, ISFS_OPEN_WRITE));
        CINS_TRY(ISFS_Write(fd, (void*)&sig, sizeof(sig)));

        strncpy((char*)&ticket.issuer, CINS_TICKET_ISSUER, 64);

        ticket.titleid = CINS_TITLEID;
        ticket.access_mask = 0xFFFF;
        memcpy((void*)&ticket.cidx_mask, (void*)cidxMask, sizeof(cidxMask));

        CINS_TRY(ISFS_Write(fd, (void*)&ticket, sizeof(ticket)));
        ISFS_Close(fd);
        fd = -1;
        CINS_TRY(ISFS_SetAttr(ticketPath, 0, 0, 0, 3, 3, 0));
    }

    stage = CINS_STAGE_TMD;
    {
        meta = (tmd*)memalign(32, 0xA4 + 0x24 * numContents);
#ifdef CINS_CALC_SHA1
        SHA1_CTX ctx;
#endif
        if (meta == NULL)
        {
            CINS_Log("Failed to allocate memory for TMD\n");
            ret = -99;
            goto error;
        }
        memset((void*)meta, 0, 0xA4 + 0x24 * numContents);

        CINS_TRY(ISFS_CreateFile(CINS_TMD_PATH, 0, 3, 3, 3));
        CINS_TRY(fd = ISFS_Open(CINS_TMD_PATH, ISFS_OPEN_WRITE));
        CINS_TRY(ISFS_Write(fd, (void*)&sig, sizeof(sig)));

        strncpy((char*)&meta->issuer, CINS_TMD_ISSUER, 64);
        meta->sys_version = CINS_SYSVERSION;
        meta->title_id = CINS_TITLEID;
        meta->group_id = CINS_GROUPID;
        meta->region = CINS_REGION_FREE;
        memcpy((void*)&meta->ratings, ratings, 16);
        meta->access_rights = CINS_ACCESS_HARDWARE;
        meta->title_version = CINS_TITLE_VERSION;
        meta->num_contents = numContents;
        meta->boot_index = bootIndex;
        meta->reserved[4] = 1; // skip drive reset

        /* Write each content struct. */
        for (i = 0; i < numContents; i++)
        {
            /* Use the index as the content ID, for simplicity. */
            meta->contents[i].cid = i;
            meta->contents[i].index = i;
            meta->contents[i].type = 1;
            meta->contents[i].size = contents[i].length;
#ifdef CINS_CALC_SHA1
            CINS_Log("Calculating SHA1 hash for %08x...\n", i);
            SHA1Init(&ctx);
            SHA1Update(&ctx, contents[i].data, contents[i].length);
            SHA1Final((u8*)&meta->contents[i].hash, &ctx);
            CINS_Log("Hash: %08x%08x%08x%08x%08x\n",
                     *(u32*)&meta->contents[i].hash[0x0],
                     *(u32*)&meta->contents[i].hash[0x4],
                     *(u32*)&meta->contents[i].hash[0x8],
                     *(u32*)&meta->contents[i].hash[0xC],
                     *(u32*)&meta->contents[i].hash[0x10]);
#else
            memcpy((void*)meta->contents[i].hash, (void*)contents[i].hash,
                   sizeof(emptyHash));
#endif
        }

        CINS_TRY(ISFS_Write(fd, (void*)meta, 0xA4 + 0x24 * numContents));

        free(meta);
        meta = NULL;
        ISFS_Close(fd);
        fd = -1;
        CINS_TRY(ISFS_SetAttr(CINS_TMD_PATH, 0, 0, 0, 3, 3, 0));
    }

    stage = CINS_STAGE_CONTENT;
    {
        for (i = 0; i < numContents; i++)
        {
            CINS_Log("Writing content " CINS_INSTALL_PATH "/%08x.app\n", i);
            snprintf(path, 64, CINS_INSTALL_PATH "/%08x.app", i);

            CINS_TRY(ISFS_CreateFile(path, 0, 3, 3, 3));
            CINS_TRY(fd = ISFS_Open(path, ISFS_OPEN_WRITE));
            CINS_TRY(ISFS_Write(fd, contents[i].data, contents[i].length));
            ISFS_Close(fd);
            CINS_TRY(ISFS_SetAttr(path, 0, 0, 0, 3, 3, 0));
            fd = -1;
        }
    }

    stage = CINS_STAGE_FINAL;
    {
        snprintf(titlePath, 64, "/title/%08x/%08x", CINS_ID_HI, CINS_ID_LO);
        snprintf(path, 64, "/title/%08x", CINS_ID_HI);

        /* Create the title directory if it doesn't already exist. The first
         * word (type) should exist, but the second one (the unique title)
         * shouldn't unless there is save data. */
        ret = ISFS_CreateDir(path, 0, 3, 3, 0);
        if (ret >= 0)
        {
            CINS_TRY(ISFS_SetAttr(path, 0, 0, 0, 3, 3, 0));
        }
        if (ret >= 0 || ret == IOS_EEXIST || ret == ISFS_EEXIST)
        {
            ret = ISFS_CreateDir(titlePath, 0, 3, 3, 1);
            if (ret == ISFS_EEXIST)
            {
                /* The title is already installed, delete content but preserve
                 * the data directory. */
                CINS_Log(
                    "Title directory already exists, deleting content...\n");
                snprintf(path, 64, "/title/%08x/%08x/content", CINS_ID_HI,
                         CINS_ID_LO);
                ret = ISFS_Delete(path);
                if (ret == ISFS_ENOENT)
                    ret = IOS_SUCCESS;
            }
        }

        CINS_TRY(ret);
        CINS_TRY(ISFS_SetAttr(titlePath, 0, 0, 0, 3, 3, 0));

        /* Adding the ticket would normally be done first in the installation.
         * Make sure this ticket doesn't already exist. And although there is
         * technically no need, this should maybe check if the title ID HI
         * directory doesn't exist and create it if so. */
        snprintf(pathd, 64, "/ticket/%08x/%08x.tik", CINS_ID_HI, CINS_ID_LO);
        ret = ISFS_Rename(ticketPath, pathd);
        if (ret < 0 && (ret == IOS_EEXIST || ret == ISFS_EEXIST))
        {
            /* Based on some experience, this might not actually happen if the
             * ticket already exists. Maybe this should be tested at some
             * point? */
            CINS_Log("Ticket already exists, deleting...\n");
            ISFS_Delete(pathd);
            ret = ISFS_Rename(ticketPath, pathd);
        }

        CINS_TRY(ret);

        /* Create the save data directory. This directory takes on the UID and
         * GID of the new title. Don't delete anything if the directory already
         * exists. */
        strncpy(pathd, titlePath, 64);
        strncat(pathd, "/data", 63);
        CINS_TRY(CINS_AddUID(CINS_TITLEID));
        const u32 uid = ret;
        const u16 gid = CINS_GROUPID;
        ret = ISFS_CreateDir(pathd, 0, 3, 3, 1);
        if (ret < 0 && ret != IOS_EEXIST && ret != ISFS_EEXIST)
        {
            CINS_Log("Failed to create the data directory, ret = %d\n", ret);
            goto error;
        }
        CINS_TRY(ISFS_SetAttr(pathd, uid, gid, 0, 3, 3, 1));

        strncpy(pathd, titlePath, 64);
        strncat(pathd, "/content", 63);
        CINS_TRY(ISFS_Rename(CINS_INSTALL_PATH, pathd));
    }
    ret = IOS_SUCCESS;

error:
    CINS_Log("Cleaning up install...\n");
    if (fd >= 0)
        ISFS_Close(fd);
    if (meta)
        free(meta);

    // Delete the install path if it didn't succeed
    if (ret < 0)
        ISFS_Delete(CINS_INSTALL_PATH);

    if (uidSysFd >= 0)
    {
        IOS_Close(uidSysFd);
        uidSysFd = -1;
    }

    if (ret < 0 && stage >= CINS_STAGE_FINAL)
    {
        /* Installation failed in the final stages. Delete these to be sure
         * there is no 'half installed' title lurking in the filesystem. */
        snprintf(titlePath, 64, "/title/%08x/%08x", CINS_ID_HI, CINS_ID_LO);
        const s32 ret2 = ISFS_Delete(titlePath);

        if (ret2 >= 0)
        {
            snprintf(path, 64, "/ticket/%08x/%08x.tik", CINS_ID_HI, CINS_ID_LO);
            ISFS_Delete(path);
        }
    }

    // Then we must reinitialize ISFS
    ISFS_Deinitialize();
    ISFS_Initialize();

    if (ret < -9999)
        ret = 0;
    if (ret > 0)
        ret = 0;
    return ret < 0 ? ret - stage * 10000 : 0;
}

s32 CINS_Uninstall()
{
    s32 ret, stage;

    CINS_Log("Begin uninstall...\n");
    stage = CINS_STAGE_DELETE_KEEP;
    ret = ES_DeleteTitleContent(CINS_TITLEID);

    if (ret < -9999)
        ret = 0;
    return ret < 0 ? ret - stage * 10000 : 0;
}

s32 CINS_IsInstalled(u64 titleID)
{
    s32 ret, status;
    u32 cnt, size;
    tmd_view* tmdView = NULL;

    status = CINS_NOT_INSTALLED;
    if (ES_GetNumTicketViews(titleID, &cnt) >= IOS_SUCCESS && cnt > 0)
    {
        CINS_Log("TicketView count = %d\n", cnt);
        CINS_TRY(ES_GetTMDViewSize(titleID, &size));

        /* Some limit. */
        if (size < 0x5c || size >= 0x400)
            goto end;
        tmdView = (tmd_view*)memalign(32, size);
        if (tmdView == NULL)
        {
            CINS_Log("Failed to allocate memory for tmdView\n");
            goto end;
        }

        CINS_TRY(ES_GetTMDView(titleID, (u8*)tmdView, size));
        CINS_Log("Installed title version = %d, internal = %d\n",
                 tmdView->title_version, CINS_TITLE_VERSION);

        if (tmdView->title_version > CINS_TITLE_VERSION)
        {
            status = CINS_NEWER_TITLE;
            goto end;
        }
        else if (tmdView->title_version < CINS_TITLE_VERSION)
        {
            status = CINS_OLDER_TITLE;
            goto end;
        }

        CINS_TRY(ES_GetTitleContentsCount(titleID, &cnt));
        if (cnt == tmdView->num_contents)
            status = CINS_INSTALLED;
        else
        {
            /* This would normally happen because the Wii preserves save data
             * when titles are deleted. Or it could've been moved to an
             * SD card? */
            CINS_Log("Num contents on flash: %d != TMD: %d\n", cnt,
                     tmdView->num_contents);
        }
    }
    else
        CINS_Log("No TicketViews\n");
error:
end:
    if (tmdView)
        free(tmdView);
    return status;
}
