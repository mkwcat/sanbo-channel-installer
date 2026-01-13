/* Simple Wii Channel Installer
 *   Written by TheLordScruffy
 *   Copyright (c) 2021 TheLordScruffy
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE. */

#include "installer.h"
#include <gctypes.h>
#include <stdio.h>
#include <string.h>
#include <ogc/es.h>
#include <ogc/isfs.h>
#include <ogc/machine/processor.h>
#include <ogc/system.h>
#include <ogc/cache.h>
#include <malloc.h>
#ifdef CINS_CALC_SHA1
#include "sha1.h"
#endif

#define CINS_DEBUG

#ifdef CINS_DEBUG
#   define CINS_Log(...) printf("CINS: " __VA_ARGS__)
#else
#   define CINS_Log(...)
#endif

#define CINS_STAGE_INIT           1
#define CINS_STAGE_TICKET         2
#define CINS_STAGE_TMD            3
#define CINS_STAGE_CONTENT        4
#define CINS_STAGE_FINAL          5
#define CINS_STAGE_FINAL_DATA     6
#define CINS_STAGE_DELETE_TIK     7
#define CINS_STAGE_DELETE_TITLE   8
#define CINS_STAGE_DELETE_KEEP    9

#define CINS_TYPE_SYSTEM            0x00000001
#define CINS_TYPE_GAME              0x00010000
#define CINS_TYPE_CHANNEL           0x00010001
#define CINS_TYPE_SYSCHANNEL        0x00010002
#define CINS_TYPE_GAMEWITHCHANNEL   0x00010004
#define CINS_TYPE_DLC               0x00010005
#define CINS_TYPE_HIDDEN            0x00010008

#define CINS_REGION_JP    0
#define CINS_REGION_US    1
#define CINS_REGION_EU    2
#define CINS_REGION_FREE  3
#define CINS_REGION_KR    4

#define CINS_ACCESS_HARDWARE  1
#define CINS_ACCESS_DVDVIDEO  2

#define IOS_SUCCESS 0
#define IOS_EEXIST  -2
#define IOS_ENOENT  -6
#define ISFS_EEXIST -105
#define ISFS_ENOENT -106

#define CINS_TMD_ISSUER     "Root-CA00000001-CP00000004"
#define CINS_TICKET_ISSUER  "Root-CA00000001-XS00000003"

#define CINS_INSTALL_PATH   "/tmp/install"
#define CINS_TICKET_PATH    CINS_INSTALL_PATH "/ticket.tik"
#define CINS_TMD_PATH       CINS_INSTALL_PATH "/title.tmd"

#define CINS_TICKET_COMMENT "CactusPresentsCodeByThwomp"

#define CINS_ID_HI ((u32)(CINS_TITLEID >> 32))
#define CINS_ID_LO ((u32)(CINS_TITLEID & 0xFFFFFFFF))


#define CINS_TRY(c) if ((ret = (c)) < 0)                                      \
    do {                                                                       \
        CINS_Log("'%s' failed with result: %d\n", #c, ret);                       \
        goto error;                                                            \
    } while(0)

static const u8 cidxMask[] =
{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0
};

#ifndef CINS_CALC_SHA1
static const u32 emptyHash[] =
{
    0, 0, 0, 0, 0
};
#endif

#define FS_MODULE_START 0x93A10000

static const u8 accessCheckBytes[] = 
{
    0xD0, 0x01, 0x25, 0x66, 0x42, 0x6D, 0x1C, 0x28
};

static u16* fsPtr;


s32
CINS_AddFSPatch (void)
{
    for (s32 i = 0;
         i < 0x2000;
         i += 2)
    {
        if (!memcmp((void*) FS_MODULE_START + i,
            accessCheckBytes, sizeof(accessCheckBytes)))
        {
            fsPtr = (u16*) (FS_MODULE_START + i);
            CINS_Log("Access patch: %08X\n", (u32) &fsPtr[3]);

            fsPtr[3] = 0x2000;  /* mov r0, #0 */
            DCFlushRange((void*) fsPtr, 2);

            return 0;
        }
    }
    return -1;
}


void
CINS_RemoveFSPatch (void)
{
    if (fsPtr != NULL) {
        fsPtr[3] = 0x1C28;
        DCFlushRange((void*) fsPtr, 2);
    }
}


s32
CINS_Install (
    CINS_Content* contents, u16 numContents, u16 bootIndex
)
{
    s32 ret, fd = -1, stage, i;
    char path[64], pathd[64], titlePath[64], ticketPath[64];
    sig_rsa2048 sig ATTRIBUTE_ALIGN(32);
    tmd* meta = NULL;
    
    CINS_Log("Starting install\n");

    stage = CINS_STAGE_INIT;
    {
        /* Recreate the temporary install path if it already exists. */
        ret = ISFS_CreateDir(CINS_INSTALL_PATH, 0, 3, 3, 0);
        if (ret < 0) {
            if (ret != IOS_EEXIST && ret != ISFS_EEXIST)
                goto error;
            CINS_TRY (ISFS_Delete(CINS_INSTALL_PATH));
            CINS_TRY (ISFS_CreateDir(CINS_INSTALL_PATH, 0, 3, 3, 0));
        }

        /* Signature doesn't matter because we're not installing using ES. You
         * could put virtually anything here, it only checks on install. */
        memset((void*) &sig, 0, sizeof(sig));
        sig.type = ES_SIG_RSA2048;
    }

    stage = CINS_STAGE_TICKET;
    {
        tik ticket ATTRIBUTE_ALIGN(32);

        memset((void*) &ticket, 0, sizeof(ticket));

        /* For some reason, you can't rename files themselves. ISFS_Rename only
         * allows you to move them to other directories. */
        snprintf(ticketPath, 64, CINS_INSTALL_PATH "/%08x.tik", CINS_ID_LO);

        CINS_TRY (ISFS_CreateFile(ticketPath, 0, 3, 3, 0));
        CINS_TRY (fd = ISFS_Open(ticketPath, ISFS_OPEN_WRITE));

        /* Write the blank signature. */
        CINS_TRY (ISFS_Write(fd, (void*) &sig, sizeof(sig)));

        strncpy((char*) &ticket.issuer, CINS_TICKET_ISSUER, 64);
#ifdef CINS_TICKET_COMMENT
        strncpy((char*) (&ticket.cipher_title_key) - 3,
            CINS_TICKET_COMMENT, 0x1C);
#endif
#if 0
        /* GCC warns 'taking address of packed member of may result in an
         * unaligned pointer value' when attempting to use the devicetype field
         * directly. */
        u32 deviceID = 0;
        CINS_TRY (ES_GetDeviceID(&deviceID));
        ticket.devicetype = deviceID;
#endif
        ticket.titleid = CINS_TITLEID;
        ticket.access_mask = 0xFFFF;
        memcpy((void*) &ticket.cidx_mask, (void*) cidxMask, sizeof(cidxMask));

        CINS_TRY (ISFS_Write(fd, (void*) &ticket, sizeof(ticket)));
        ISFS_Close(fd);
        fd = -1;
    }

    stage = CINS_STAGE_TMD;
    {
        meta = memalign(32, 0xA4 + 0x24 * numContents);
#ifdef CINS_CALC_SHA1
        SHA1_CTX ctx;
#endif
        if (meta == NULL) {
            CINS_Log("Failed to allocate memory for TMD\n");
            ret = -99;
            goto error;
        }
        memset((void*) meta, 0, 0xA4 + 0x24 * numContents);

        CINS_TRY (ISFS_CreateFile(CINS_TMD_PATH, 0, 3, 3, 0));
        CINS_TRY (fd = ISFS_Open(CINS_TMD_PATH, ISFS_OPEN_WRITE));

        /* Rewrite the same blank signature. */
        CINS_TRY (ISFS_Write(fd, (void*) &sig, sizeof(sig)));

        strncpy((void*) &meta->issuer, CINS_TMD_ISSUER, 64);
        meta->sys_version    = CINS_SYSVERSION;
        meta->title_id       = CINS_TITLEID;
        meta->group_id       = CINS_GROUPID;
        meta->region         = CINS_REGION_FREE;
        meta->access_rights  = CINS_ACCESS_HARDWARE;
        meta->title_version  = CINS_TITLE_VERSION;
        meta->num_contents   = numContents;
        meta->boot_index     = bootIndex;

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
            SHA1Final((u8*) &meta->contents[i].hash, &ctx);
            CINS_Log("Hash: %08x%08x%08x%08x%08x\n",
                 *(u32*) &meta->contents[i].hash[0x0],
                 *(u32*) &meta->contents[i].hash[0x4],
                 *(u32*) &meta->contents[i].hash[0x8],
                 *(u32*) &meta->contents[i].hash[0xC],
                 *(u32*) &meta->contents[i].hash[0x10]
            );
#else
            memcpy((void*) meta->contents[i].hash,
                   (void*) contents[i].hash, sizeof(emptyHash));
#endif
        }

        CINS_TRY (ISFS_Write(fd, (void*) meta, 0xA4 + 0x24 * numContents));

        free(meta);
        meta = NULL;
        ISFS_Close(fd);
        fd = -1;
    }

    stage = CINS_STAGE_CONTENT;
    {
        for (i = 0; i < numContents; i++)
        {
            CINS_Log("Writing content " CINS_INSTALL_PATH "/%08x.app\n", i);
            snprintf(path, 64, CINS_INSTALL_PATH "/%08x.app", i);

            CINS_TRY (ISFS_CreateFile(path, 0, 3, 3, 0));
            CINS_TRY (fd = ISFS_Open(path, ISFS_OPEN_WRITE));
            CINS_TRY (ISFS_Write(fd, contents[i].data, contents[i].length));
            ISFS_Close(fd);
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

        if (ret >= 0 || ret == IOS_EEXIST || ret == ISFS_EEXIST)
        {
            ret = ISFS_CreateDir(titlePath, 0, 3, 3, 1);
            if (ret == ISFS_EEXIST) {
                /* The title is already installed, delete content but preserve
                 * the data directory. */
                CINS_Log(
                    "Title directory already exists, deleting content...\n"
                );
                snprintf(path, 64, "/title/%08x/%08x/content",
                         CINS_ID_HI, CINS_ID_LO);
                ret = ISFS_Delete(path);
                if (ret == ISFS_ENOENT)
                    ret = IOS_SUCCESS;
            }
        }

        CINS_TRY (ret);

        /* Adding the ticket would normally be done first in the installation.
         * Make sure this ticket doesn't already exist. And although there is
         * technically no need, this should maybe check if the title ID HI
         * directory doesn't exist and create it if so. */
        snprintf(pathd, 64, "/ticket/%08x/%08x.tik", CINS_ID_HI, CINS_ID_LO);
        ret = ISFS_Rename(ticketPath, pathd);
        if (ret < 0 && (ret == IOS_EEXIST || ret == ISFS_EEXIST)) {
            /* Based on some experience, this might not actually happen if the
             * ticket already exists. Maybe this should be tested at some
             * point? */
            CINS_Log("Ticket already exists, deleting...\n");
            ISFS_Delete(pathd);
            ret = ISFS_Rename(ticketPath, pathd);
        }

        CINS_TRY (ret);

        /* This directory is necessary for the Wii Menu to function
         * correctly, but also don't overwrite any data that might already
         * exist. */
        strncpy(pathd, titlePath, 64);
        strncat(pathd, "/data", 63);
        ret = ISFS_CreateDir(pathd, 0, 3, 3, 1);
        if (ret < 0 && ret != IOS_EEXIST && ret != ISFS_EEXIST) {
            CINS_Log("Failed to create the data directory, ret = %d\n", ret);
            goto error;
        }

        strncpy(pathd, titlePath, 64);
        strncat(pathd, "/content", 63);
        CINS_TRY (ISFS_Rename(CINS_INSTALL_PATH, pathd));
    }
    ret = IOS_SUCCESS;

error:
    CINS_Log("Cleaning up install...\n");
    if (fd >= 0)
        ISFS_Close(fd);
    if (meta)
        free(meta);
    ISFS_Delete(CINS_INSTALL_PATH);

    if (ret < 0 && stage >= CINS_STAGE_FINAL)
    {
        /* Installation failed in the final stages. Delete these to be sure
         * there is no 'half installed' title lurking in the filesystem. */
        ISFS_Delete(titlePath);
        snprintf(path, 64, "/ticket/%08x/%08x.tik", CINS_ID_HI, CINS_ID_LO);
        ISFS_Delete(path);
    }

    if (ret < -9999)
        ret = 0;
    if (ret > 0)
        ret = 0;
    return ret < 0 ? ret - stage * 10000 : 0;
}


s32
CINS_Uninstall (bool deleteSaveData)
{
    char path[64], titlePath[64];
#if 0
    char ticketPath[64];
#endif
    s32 ret, stage;
    u32 cnt;

    CINS_Log("Begin uninstall...\n");
    snprintf(titlePath, 64, "/title/%08X/%08X", CINS_ID_HI, CINS_ID_LO);
#if 0
    snprintf(ticketPath, 64, "/ticket/%08X/%08X.tik", CINS_ID_HI, CINS_ID_LO);

    stage = CINS_STAGE_DELETE_TIK;

    ret = ISFS_Delete(ticketPath);
    if (ret != IOS_ENOENT && ret != ISFS_ENOENT) {
        /* Deleting the ticket is not 100% necessary. */
        CINS_Log("Failed to delete ticket\n");
    }
#endif
    /* Set ret to less than zero so it deletes the full directory if this is not
     * true. */
    ret = -1;
    if (!deleteSaveData)
    {
        stage = CINS_STAGE_DELETE_KEEP;
        CINS_TRY(ES_DeleteTitleContent(CINS_TITLEID));

        snprintf(path, 64, "/title/%08X/%08X/data", CINS_ID_HI, CINS_ID_LO);
        ret = ISFS_ReadDir(path, NULL, &cnt);
        /* ret < 0 would normally cause a failure in the Wii Menu channel
         * uninstaller, but we're smarter than that. */
        if (ret >= 0 && cnt == 0)
            ret = -1;
        else CINS_Log(
            "The /data directory is not empty, skipping full uninstall.\n");
    }
error:
    if (ret < 0)
    {
        /* Delete the entire title directory on an error. */
        ret = ISFS_Delete(titlePath);
        if (ret < 0) {
            if (ret != IOS_ENOENT && ret != ISFS_ENOENT)
                CINS_Log("Failed to delete title\n");
            else
                ret = IOS_SUCCESS;
        }
#if 0
        if (ret >= IOS_SUCCESS)
        {
            /* Delete title top directory if there are no other titles.
             * (untested) */
            u32 num;

            snprintf(titlePath, 64, "/title/%08X", CINS_ID_HI);
            ret = ISFS_ReadDir(titlePath, NULL, &num);

            if (ret >= IOS_SUCCESS && num == 0 &&
                ISFS_Delete(titlePath) < IOS_SUCCESS)
                CINS_Log("Failed to delete title top directory\n");

            ret = IOS_SUCCESS;
        }
#endif
    }

    if (ret < -9999)
        ret = 0;
    return ret < 0 ? ret - stage * 10000 : 0;
}


s32
CINS_IsInstalled (u64 titleID)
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
        tmdView = memalign(32, size);
        if (tmdView == NULL) {
            CINS_Log("Failed to allocate memory for tmdView\n");
            goto end;
        }

        CINS_TRY(ES_GetTMDView(titleID, (u8*) tmdView, size));
        CINS_Log("Installed title version = %d, internal = %d\n",
                 tmdView->title_version, CINS_TITLE_VERSION);

        if (tmdView->title_version > CINS_TITLE_VERSION) {
            status = CINS_NEWER_TITLE;
            goto end;
        } else if (tmdView->title_version < CINS_TITLE_VERSION) {
            status = CINS_OLDER_TITLE;
            goto end;
        }

        CINS_TRY(ES_GetTitleContentsCount(titleID, &cnt));
        if (cnt == tmdView->num_contents)
            status = CINS_INSTALLED;
        else {
            /* This would normally happen because the Wii preserves save data
             * when titles are deleted. Or it could've been moved to an
             * SD card? */
            CINS_Log("Num contents on NAND: %d != TMD: %d\n",
                     cnt, tmdView->num_contents);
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
