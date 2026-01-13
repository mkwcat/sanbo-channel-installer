#include <stdio.h>
#include "installer.h"
#include <gctypes.h>
#include <ogc/isfs.h>
#include <gccore.h>
#include <wiiuse/wpad.h>

#include <fat.h>

#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <ogc/machine/processor.h>
#include <ogc/lwp_watchdog.h>
#include <ogc/system.h>

static void *xfb = NULL;
static GXRModeObj *rmode = NULL;

extern u8 _00000000_app[];
extern u32 _00000000_app_size;
extern u8 _00000001_app[];
extern u32 _00000001_app_size;
extern u8 _00000002_app[];
extern u32 _00000002_app_size;

u32 __SYS_GetRTC(u32*);



void copyfile(char* path, char* sdpath)
{
    printf("copy file\n");
    s32 fd = IOS_Open(path, 1);
    if (fd < 0) {
        printf("Open failure: %s\n", path);
        return;
    }

    u32 size = IOS_Seek(fd, 0, SEEK_END);
    IOS_Seek(fd, 0, SEEK_SET);
    IOS_Read(fd, (void*) 0x90100000, size);

    FILE* f = fopen(sdpath, "wb");
    if (f != NULL) {
        fwrite((void*) 0x90100000, size, 1, f);
        fclose(f);
    }

    IOS_Close(fd);
}

int main()
{
    CINS_Content contents[3];

    // Initialise the video system
	VIDEO_Init();

	// This function initialises the attached controllers
	WPAD_Init();

	// Obtain the preferred video mode from the system
	// This will correspond to the settings in the Wii menu
	rmode = VIDEO_GetPreferredMode(NULL);

	// Allocate memory for the display in the uncached region
	xfb = MEM_K0_TO_K1(SYS_AllocateFramebuffer(rmode));

	// Initialise the console, required for printf
	console_init(xfb,20,20,rmode->fbWidth,rmode->xfbHeight,rmode->fbWidth*VI_DISPLAY_PIX_SZ);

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
	if(rmode->viTVMode&VI_NON_INTERLACE) VIDEO_WaitVSync();


	// The console understands VT terminal escape codes
	// This positions the cursor on row 2, column 0
	// we can use variables for this with format codes too
	// e.g. printf ("\x1b[%d;%dH", row, column );
	printf("\x1b[2;0H");

    //printf("ISFS_CreateFile(/sys/launch.sys) = %d\n", ISFS_CreateFile("/sys/launch.sys", 0, 3, 3, 0));

    //fatInitDefault();

    //write16(0x0d8b420a, 0);
    //printf("MEM_PROT disabled\n");

    //printf("PPCBOOT: %d\n", read32(0x0D4FD268));
    //printf("PPCBOOT: %d\n", read32(0x0D4FD0E8));

    //if (ret < 0)
    //    goto error;
    
    //printf("PPCBOOT: %d\n", read32(0x0D4FD268));
    //printf("PPCBOOT: %d\n", read32(0x0D4FD0E8));
    //printf("%d %d\n", read32(0x34), read32(0x38));
    //ret = IOS_Open("/ticket/00000001/00000002.tik", 1);
    //printf("%d\n", ret);

    //ISFS_Initialize();

#if 0
    //s32 ret = 0;
    printf("PatchFS ret = %d\n", ret);
    printf("ISFS_Initialize() = %d\n", ISFS_Initialize());

    if (ret >= 0)
    {
        printf("ISFS_Delete(/sys/launch.sys) = %d\n", ISFS_Delete("/sys/launch.sys"));
        printf("ISFS_CreateFile(/sys/launch.sys) = %d\n", ret = ISFS_CreateFile("/sys/launch.sys", 0, 3, 3, 0));
        if (ret >= 0)
        {
            int fd = IOS_Open("/sys/launch.sys", 2);
            u8 writedata[] = { 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02 };
            IOS_Write(fd, (void*) writedata, 8);
            IOS_Close(fd);
            sleep(3);
            __IOS_LaunchNewIOS(80);
        }
    }


    ISFS_Initialize();
#endif

    //copyfile("/ticket/00010001/53415041.tik", "/cins/ticket.tik");
    //copyfile("/title/00010001/53415041/content/title.tmd", "/cins/title.tmd");

	s32 ret;

    if (CINS_IsInstalled(CINS_TITLEID) != CINS_INSTALLED) {
        printf("Title is not installed\n");
    

        contents[0].data = _00000000_app;
        contents[0].length = _00000000_app_size;
        contents[1].data = _00000001_app;
        contents[1].length = _00000001_app_size;

        u64 start = gettick();
        ret = CINS_Install(contents, 2, 1);
        printf("CINS_Install time: %f seconds\n", (double)(ticks_to_microsecs(gettick() - start)) / 1000000);
    }
    else {
        printf("Title is installed\n");
        u64 start = gettick();
        ret = CINS_Uninstall();
        printf("CINS_Uninstall time: %f seconds\n", (double)(ticks_to_microsecs(gettick() - start)) / 1000000);
    }


error:
    if (ret < 0)
        printf("CINS_Install error code: %05d\n", -ret);

    while(1) {

		// Call WPAD_ScanPads each loop, this reads the latest controller states
		WPAD_ScanPads();

		// WPAD_ButtonsDown tells us which buttons were pressed in this loop
		// this is a "one shot" state which will not fire again until the button has been released
		u32 pressed = WPAD_ButtonsDown(0);

		// We return to the launcher application via exit
		if ( pressed & WPAD_BUTTON_HOME ) exit(0);

		// Wait for the next frame
		VIDEO_WaitVSync();
	}

	return 0;
}