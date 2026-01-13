#include "palapeli.h"
#include "haxx.h"
#include <algorithm>
#include <assert.h>
#include <gctypes.h>
#include <malloc.h>
#include <ogc/es.h>
#include <ogc/ipc.h>
#include <ogc/machine/processor.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

#define CINS_TMD_ISSUER "Root-CA00000001-CP00000004"
#define CINS_TICKET_ISSUER "Root-CA00000001-XS00000003"

#define CINS_ID_HI ((u32) (CINS_TITLEID >> 32))
#define CINS_ID_LO ((u32) (CINS_TITLEID & 0xFFFFFFFF))

#define pala_printf printf

class AES
{
private:
    enum class AESIoctl {
        Encrypt = 2,
        Decrypt = 3,
    };

    static constexpr u32 MaxInputSize = 0x10000;

public:
    AES()
    {
        m_fd = IOS_Open("/dev/aes", 0);
        if (!m_fd) {
            pala_printf(
              "AES::AES: Failed to open /dev/aes, typical Dolphin user smh!\n"
              "    Kevin should add /dev/aes support to Dolphin\n");
            abort();
        }
    }

    ~AES()
    {
        if (m_fd >= 0)
            IOS_Close(m_fd);
    }

    /*
     * AES-128 CBC encrypt a block using the AES hardware engine.
     */
    s32 Encrypt(const u8* key, u8* iv, const void* input, u32 size,
                void* output)
    {
        ioctlv vec[4];
        vec[0].data = const_cast<void*>(input);
        vec[0].len = size;
        vec[1].data = const_cast<u8*>(key);
        vec[1].len = 16;
        vec[2].data = output;
        vec[2].len = size;
        vec[3].data = iv;
        vec[3].len = 16;
        return IOS_Ioctlv(m_fd, s32(AESIoctl::Encrypt), 2, 2, vec);
    }

    /*
     * AES-128 CBC decrypt a block using the AES hardware engine.
     */
    s32 Decrypt(const u8* key, u8* iv, const void* input, u32 size,
                void* output)
    {
        ioctlv vec[4];
        vec[0].data = const_cast<void*>(input);
        vec[0].len = size;
        vec[1].data = const_cast<u8*>(key);
        vec[1].len = 16;
        vec[2].data = output;
        vec[2].len = size;
        vec[3].data = iv;
        vec[3].len = 16;
        return IOS_Ioctlv(m_fd, s32(AESIoctl::Decrypt), 2, 2, vec);
    }

private:
    s32 m_fd = -1;
};

constexpr bool ValidJumptablePtr(u32 address)
{
    return address >= 0xFFFF0040 && !(address & 3);
}

constexpr bool ValidKernelCodePtr(u32 address)
{
    return address >= 0xFFFF0040 && (address & 2) != 2;
}

static u32 FindSyscallTable()
{
    u32 undefinedHandler = read32(0x0D4E0024);
    if (read32(0x0D4E0004) != 0xE59FF018 || undefinedHandler < 0xFFFF0040 ||
        undefinedHandler >= 0xFFFFF000 || (undefinedHandler & 3) ||
        read32(undefinedHandler - 0xF2B00000) != 0xE9CD7FFF) {
        pala_printf("FindSyscallTable: Invalid undefined handler\n");
        return 0;
    }

    for (s32 i = 0x300; i < 0x700; i += 4) {
        if (read32(undefinedHandler - 0xF2B00000 + i) == 0xE6000010 &&
            ValidJumptablePtr(read32(undefinedHandler - 0xF2B00000 + i + 4)) &&
            ValidJumptablePtr(read32(undefinedHandler - 0xF2B00000 + i + 8)))
            return read32(undefinedHandler - 0xF2B00000 + i + 8) - 0xF2B00000;
    }

    pala_printf("FindSyscallTable: No jumptable found\n");
    return 0;
}

static bool isDolphin()
{
    // Check for /dev/dolphin
    s32 fd = IOS_Open("/dev/dolphin", 0);
    if (fd >= 0) {
        IOS_Close(fd);
        return true;
    }

    // Or on an older version of dolphin, /dev/sha wouldn't exist.
    if ((fd = IOS_Open("/dev/sha", 0)) == -106) {
        return true;
    }

    if (fd >= 0) {
        IOS_Close(fd);
    }
    return false;
}

static const u16 NewVerifySign[] alignas(32) = {
  0x2000, // mov r0, #0
  0x4770, // bx lr
};

static const u8 cidxMask[] = {
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
  0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0,    0,    0,    0,    0,    0,    0,
  0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,
  0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0};

static const u8 ratings[] = {0x80, 0x00, 0x03, 0x03, 0x04, 0x03, 0x00, 0x80,
                             0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00};

bool Palapeli_Install(CINS_Content* contents, u16 numContents, u16 bootIndex)
{
    AES aes;

    static constexpr u32 WriteSize = 0x1000;

    struct LazyRAII {
        LazyRAII()
        {
            cryptData = (u8*) memalign(32, WriteSize);
            assert(cryptData);

            if (isDolphin()) {
                pala_printf("LazyRAII: we're actually on dolphin so we're "
                            "skipping this\n");
                ok = true;
                skipPatch = true;
                return;
            }

            if (!Haxx_GetBusAccess()) {
                pala_printf("LazyRAII: Failed to get bus access\n");
                return;
            }

            jumptable = FindSyscallTable();
            if (jumptable == 0) {
                return;
            }

            // Get the pointer to the IOSC_VerifyPublicKeySign syscall
            Haxx_FlushRange(NewVerifySign, sizeof(NewVerifySign));
            addr = jumptable + 0x6C * 4;
            oldaddr = read32(addr);
            // +1 to convert to thumb
            write32(addr, u32(NewVerifySign) + 1);

            ok = true;
        }

        ~LazyRAII()
        {
            if (!skipPatch) {
                if (ok) {
                    // Let's remove our patches
                    write32(addr, oldaddr);
                }

                // deescalate privileges
                Haxx_RemoveBusAccess();
            }

            if (cryptData)
                free(cryptData);

            if (metaData)
                free(metaData);

            if (addTitleStart)
                ES_AddTitleCancel();
        }

        bool ok = false;
        bool skipPatch = false;
        u32 jumptable = 0;
        u32 addr = 0;
        u32 oldaddr = 0;

        u8* cryptData = nullptr;
        void* metaData = nullptr;

        bool addTitleStart = false;
    };

    LazyRAII raii;
    if (raii.ok) {
        pala_printf("Palapeli_Install: We patched uwu!\n");
    } else {
        return false;
    }

    // god I hate libogc ES so much
    struct Ticket {
        sig_rsa2048 theSig;
        tik theTik;
    };

    Ticket ticket ATTRIBUTE_ALIGN(32) = {};

    ticket.theSig.type = ES_SIG_RSA2048;
    strncpy((char*) &ticket.theTik.issuer, CINS_TICKET_ISSUER, 64);

    ticket.theTik.titleid = CINS_TITLEID;
    ticket.theTik.access_mask = 0xFFFF;
    memcpy((void*) &ticket.theTik.cidx_mask, (void*) cidxMask,
           sizeof(cidxMask));

    memcpy(ticket.theTik.cipher_title_key, "mkw-sp is better", 16);

    // god I hate flexible arrays so much
    raii.metaData =
      memalign(32, sizeof(sig_rsa2048) + 0xA4 + 0x24 * numContents);
    *(u32*) raii.metaData = ES_SIG_RSA2048; // Yes.
    tmd* meta = (tmd*) ((u8*) raii.metaData + sizeof(sig_rsa2048));

    strncpy((char*) &meta->issuer, CINS_TMD_ISSUER, 64);
    meta->sys_version = CINS_SYSVERSION;
    meta->title_id = CINS_TITLEID;
    meta->group_id = CINS_GROUPID;
    meta->region = CINS_REGION_FREE;
    memcpy((void*) &meta->ratings, ratings, 16);
    meta->access_rights = CINS_ACCESS_HARDWARE;
    meta->title_version = CINS_TITLE_VERSION;
    meta->num_contents = numContents;
    meta->boot_index = bootIndex;
    meta->reserved[4] = 1; // skip drive reset, good for sanbo

    // Write each content struct
    for (u32 i = 0; i < numContents; i++) {
        // use the index as the content ID, for simplicity :3
        // but this could be a bad idea for updating?
        meta->contents[i].cid = i;
        meta->contents[i].index = i;
        meta->contents[i].type = 1;
        meta->contents[i].size = contents[i].length;
        memcpy((void*) meta->contents[i].hash, (void*) contents[i].hash, 20);
    }

    // If this fails, kEvin's fault
    // umm I don't think certificates are necessary?? I could be totally wrong
    // though
    s32 ret = ES_AddTicket((signed_blob*) &ticket, sizeof(ticket), nullptr, 0,
                           nullptr, 0);
    if (ret < 0) {
        pala_printf("Palapeli_Install: ES_AddTicket failed with error %d\n",
                    ret);
        return false;
    }

    // Another one that fails if kevin's fault
    ret = ES_AddTitleStart((signed_blob*) raii.metaData,
                           sizeof(sig_rsa2048) + 0xA4 + 0x24 * numContents,
                           nullptr, 0, nullptr, 0);
    if (ret < 0) {
        pala_printf("Palapeli_Install: ES_AddTitleStart failed with error %d\n",
                    ret);
        return false;
    }
    // To automatically cancel title on return
    raii.addTitleStart = true;

    pala_printf("Palapeli_Install: It's actually working???\n");
    for (u32 i = 0; i < numContents; i++) {
        pala_printf("Palapeli_Install: Cycling content %u\n", i);

        // "mkw-sp is better" decrypted
        static const u8 DecryptedTitleKey[32] = {
          0x62, 0xD1, 0x2D, 0xEF, 0xAF, 0x50, 0xBC, 0xED,
          0x01, 0x74, 0x74, 0x8D, 0x7F, 0x70, 0x4E, 0x64,
        };

        // Pad to 32 bytes for a safer cache
        u8 key[32] alignas(32) = {};
        memcpy(key, DecryptedTitleKey, 16);
        u8 iv[32] alignas(32) = {};
        iv[0] = (i >> 8) & 0xFF;
        iv[1] = (i >> 8) & 0xFF;

        s32 cfd = ES_AddContentStart(CINS_TITLEID, i);

        // Must encrypt content!
        for (u32 pos = 0; pos < contents[i].length; pos += WriteSize) {
            u32 size = std::min<u32>(contents[i].length - pos, WriteSize);

            ret = aes.Encrypt(key, iv, contents[i].data + pos, size,
                              raii.cryptData);
            if (ret != 0) {
                pala_printf("Palapeli_Install: AES encryption failed: %d\n",
                            ret);
                return false;
            }

            ret = ES_AddContentData(cfd, raii.cryptData, size);
            if (ret != 0) {
                pala_printf("Palapeli_Install: ES_AddContentData failed: %d\n",
                            ret);
                return false;
            }
        }

        ret = ES_AddContentFinish(cfd);
        if (ret < 0) {
            pala_printf("Palapeli_Install: ES_AddContentFinish, which "
                        "shouldn't fail, failed: %d\n",
                        ret);
            return false;
        }
    }

    pala_printf("Palapeli_Install: Done with the contents\n");

    ret = ES_AddTitleFinish();
    if (ret < 0) {
        pala_printf("Palapeli_Install: ES_AddTitleFinish, which "
                    "shouldn't fail, failed: %d\n",
                    ret);
        return false;
    }

    // Disable automatic cancel
    raii.addTitleStart = false;
    pala_printf("Palapeli_Install: Yoooooooooo install worked!?\n");
    return true;
}

#define CINS_Log(...) pala_printf("CINS: " __VA_ARGS__)

// Not sure why clang-format decided to do two space indentation here
#define CINS_TRY(c)                                                            \
  if ((ret = (c)) < 0)                                                         \
    do {                                                                       \
      CINS_Log("'%s' failed with result: %d\n", #c, ret);                      \
      goto error;                                                              \
  } while (0)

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
    if (ES_GetNumTicketViews(titleID, &cnt) >= IOS_SUCCESS && cnt > 0) {
        CINS_Log("TicketView count = %d\n", cnt);
        CINS_TRY(ES_GetTMDViewSize(titleID, &size));

        /* Some limit. */
        if (size < 0x5c || size >= 0x400)
            goto end;
        tmdView = (tmd_view*) memalign(32, size);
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
            CINS_Log("Num contents on flash: %d != TMD: %d\n", cnt,
                     tmdView->num_contents);
        }
    } else
        CINS_Log("No TicketViews\n");
error:
end:
    if (tmdView)
        free(tmdView);
    return status;
}
