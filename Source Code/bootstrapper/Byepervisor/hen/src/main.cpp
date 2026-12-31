#include <climits>
#include <stdint.h>

#include "fpkg.h"
#include "fself.h"
#include "hook.h"
#include "kdlsym.h"
#include "patch_shellcore.h"
#include "util.h"

struct args
{
    uint64_t fptr;
    uint64_t fw;
    uint64_t kernel_base;
};

extern "C" {
    int kernel_main(void *td, struct args *args);
}

/**
 * @brief The kernel sysent entrypoint
 * 
 * @param td struct thread* The calling thread
 * @param args struct args* Syscall arguments
 * @return int 0 on success, error otherwise
 */
#pragma pack(push, 1) // Ensure no padding is added
typedef struct {
    int current_time;        // 4 bytes
    int expire_time;        // 4 bytes

    int field3;        // 4 bytes
    int field4;        // 4 bytes

    int field5;        // 4 bytes

} DevAct_Info;
#pragma pack(pop)

#define DEVACT_GET_EXPIRERATION_INFO 0x40144401

static int Devact_OnIoctl(struct cdev* p_Device, u_long p_Command, caddr_t p_Data, int32_t p_FFlag, struct thread* p_Thread){
    auto printf = (void (*)(const char *fmt, ...)) kdlsym(KERNEL_SYM_PRINTF);
    auto devact_Ioctl = (int (*)(struct cdev *dev, u_long cmd, caddr_t data, int fflag, struct thread *td)) kdlsym(KERNEL_SYM_DEVACTIOCTL);
    

   // printf("Devact_OnIoctl: 0x%lx, flags %lu\n", p_Command, p_FFlag);
    DevAct_Info *devact_info = reinterpret_cast<DevAct_Info*>(p_Data);
    devact_info->current_time = devact_info->expire_time = 0;

    int ret = devact_Ioctl(p_Device, p_Command, p_Data, p_FFlag, p_Thread);
    if (ret != 0) {
        printf("devact_Ioctl: devact_onIocl failed\n");
        return ret;
    }

    if(p_Command == DEVACT_GET_EXPIRERATION_INFO){
      //  printf("Current SBL time: %d Expire date: %d\n", custom->current_time, custom->expire_time);
        devact_info->expire_time =  INT_MAX-1;
        devact_info->current_time = 0;
    }

    return ret;
}


int kernel_main(void *td, struct args *args)
{
    int ret = -1;
    //bool is_testkit = false;

    curthread = td;
    init_kdlsym(args->fw, args->kernel_base);

    // kdlsym assignments
    auto printf = (void (*)(const char *fmt, ...)) kdlsym(KERNEL_SYM_PRINTF);

    // Reset hooks before installing new ones
    printf("[HEN] Resetting hooks\n");
    for (int i = 0; i < HOOK_MAX; i++) {
        reset_hook((hook_id) i);
    }

    // Install new hooks
    printf("[HEN] Applying test hook\n");
    ret = apply_test_hook();
    if (ret != 0) {
        printf("[HEN] Failed to apply test hook\n");
        return -1;
    }

    printf("[HEN] Applying fself hooks\n");
    apply_fself_hooks();

    printf("[HEN] Applying fpkg hooks\n");
    apply_fpkg_hooks();

    if(!if_exists("/system/priv/lib/libSceDeci5Ttyp.sprx")){
        printf("[HEN][RETAIL ONLY] Applying shellcore patches\n");
        apply_shellcore_patches();
    }
    else {
        printf("[HEN] Testkit detected... skipping patches and patching devact\n");
        install_hook(HOOK_DEVACT_IOCTL, (void *) &Devact_OnIoctl);
    }

    return 0;
}