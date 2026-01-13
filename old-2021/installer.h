/* installer.h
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

#ifndef _CINS_INSTALLER_H
#define _CINS_INSTALLER_H

#include <gctypes.h>
#include <stdbool.h>
#include <ogc/es.h>
#include <string.h>

typedef struct
{
    const void* data;
    size_t length;
    u32 hash[5];
} CINS_Content;

#define CINS_TITLEID 0x0001000153415041
#define CINS_GROUPID 0x5453
/* IOS58 */
#define CINS_SYSVERSION 0x000000010000003A
#define CINS_TITLE_VERSION 0x0100

s32 CINS_Install(
    CINS_Content* contents, u16 numContents,
    u16 bootIndex
);
s32 CINS_Uninstall(bool deleteSaveData);
s32 CINS_IsInstalled(u64 titleID);

s32 CINS_AddFSPatch(void);
void CINS_RemoveFSPatch(void);

#define CINS_INSTALLED      0
#define CINS_NOT_INSTALLED  1
#define CINS_OLDER_TITLE    2
#define CINS_NEWER_TITLE    3

#endif // _CINS_INSTALLER_H
