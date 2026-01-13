#include "haxx.h"
#include <gccore.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <wiiuse/wpad.h>

static void* xfb = NULL;
static GXRModeObj* rmode = NULL;

static void TryIOSExploit(int iosVersion)
{
    do
    {
        printf("Reloading into IOS%d...\n", iosVersion);
        if (IOS_ReloadIOS(iosVersion) < 0)
        {
            printf("Failed to launch IOS%d\n", iosVersion);
            sleep(5);
            return;
        }
    } while (Haxx_CheckBusAccess());

    bool result = Haxx_GetBusAccess();
    if (result)
    {
        printf("IOS exploit succeeded!\n");
    }
    else
    {
        printf("========= IOS exploit failed! =========\n");
        sleep(5);
    }
}

//---------------------------------------------------------------------------------
int main(int argc, char** argv)
{
    //---------------------------------------------------------------------------------

    // Initialise the video system
    VIDEO_Init();

    // Obtain the preferred video mode from the system
    // This will correspond to the settings in the Wii menu
    rmode = VIDEO_GetPreferredMode(NULL);

    // Allocate memory for the display in the uncached region
    xfb = MEM_K0_TO_K1(SYS_AllocateFramebuffer(rmode));

    // Initialise the console, required for printf
    console_init(xfb, 20, 20, rmode->fbWidth, rmode->xfbHeight,
                 rmode->fbWidth * VI_DISPLAY_PIX_SZ);

    // Set up the video registers with the chosen mode
    VIDEO_Configure(rmode);

    // Tell the video hardware where our display memory is
    VIDEO_SetNextFramebuffer(xfb);

    // Make the display visible
    VIDEO_SetBlack(FALSE);

    // Flush the video register changes to the hardware
    VIDEO_Flush();

    // Wait for Video setup to complete
    VIDEO_WaitVSync();
    if (rmode->viTVMode & VI_NON_INTERLACE)
        VIDEO_WaitVSync();

    // The console understands VT terminal escape codes
    // This positions the cursor on row 2, column 0
    // we can use variables for this with format codes too
    // e.g. printf ("\x1b[%d;%dH", row, column );
    printf("\x1b[2;0H");

    TryIOSExploit(9);
    TryIOSExploit(12);
    TryIOSExploit(13);
    TryIOSExploit(14);
    TryIOSExploit(15);
    TryIOSExploit(17);
    TryIOSExploit(21);
    TryIOSExploit(22);
    TryIOSExploit(28);
    TryIOSExploit(31);
    TryIOSExploit(33);
    TryIOSExploit(34);
    TryIOSExploit(35);
    TryIOSExploit(36);
    TryIOSExploit(37);
    TryIOSExploit(38);
    TryIOSExploit(53);
    TryIOSExploit(55);
    TryIOSExploit(56);
    TryIOSExploit(57);
    TryIOSExploit(58);
    TryIOSExploit(59);
    TryIOSExploit(61);
    TryIOSExploit(62);
    TryIOSExploit(80);

    // This function initialises the attached controllers
    WPAD_Init();

    printf("Press HOME to exit\n");

    while (1)
    {
        // Call WPAD_ScanPads each loop, this reads the latest controller states
        WPAD_ScanPads();

        // WPAD_ButtonsDown tells us which buttons were pressed in this loop
        // this is a "one shot" state which will not fire again until the button
        // has been released
        u32 pressed = WPAD_ButtonsDown(0);

        // We return to the launcher application via exit
        if (pressed & WPAD_BUTTON_HOME)
            exit(0);

        // Wait for the next frame
        VIDEO_WaitVSync();
    }

    return 0;
}
