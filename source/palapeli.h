#pragma once

#include <gctypes.h>

struct CINS_Content {
    const u8* data;
    u64 length;
    u32 hash[5]; // MUST BE PROVIDED NOW
};

#define CINS_TITLEID 0x0001000153415030
#define CINS_GROUPID 0x5453
/* IOS58 */
#define CINS_SYSVERSION 0x000000010000003A
#define CINS_TITLE_VERSION 0x0100

bool Palapeli_Install(CINS_Content* contents, u16 numContents, u16 bootIndex);

s32 CINS_Uninstall();
s32 CINS_IsInstalled(u64 titleID);

#define CINS_INSTALLED 0
#define CINS_NOT_INSTALLED 1
#define CINS_OLDER_TITLE 2
#define CINS_NEWER_TITLE 3
