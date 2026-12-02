/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* "Safely remove" for the WinLUKS integration tests (runs in the Windows VM).
 *
 *   ejector <serial>
 *       Finds the disk whose device instance ID contains <serial>, walks up to the removable
 *       ancestor (the USB device) and asks PnP to eject it, as Explorer's "Eject" does.
 *       Prints EJECT_OK, or EJECT_VETOED <veto type> <veto name>, or EJECT_FAILED <cr>.
 *       Exit code: 0 ejected, 1 vetoed, 2 other failure. */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <wchar.h>

static const wchar_t* veto_names[] = { L"Unknown", L"LegacyDevice", L"PendingClose", L"WindowsApp", L"WindowsService",
                                       L"OutstandingOpen", L"Device", L"Driver", L"IllegalDeviceRequest", L"InsufficientPower",
                                       L"NonDisableable", L"LegacyDriver", L"InsufficientRights", L"AlreadyRemoved" };

int wmain(int argc, wchar_t** argv) {
    ULONG len;
    wchar_t* list;
    DEVINST inst = 0;
    CONFIGRET cr;

    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc != 2) {
        printf("usage: ejector <disk serial>\n");
        return 64;
    }

    if (CM_Get_Device_ID_List_SizeW(&len, L"{4d36e967-e325-11ce-bfc1-08002be10318}", CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT) !=
        CR_SUCCESS)
        return 2;

    list = calloc(len + 1, sizeof(wchar_t));
    if (!list || CM_Get_Device_ID_ListW(L"{4d36e967-e325-11ce-bfc1-08002be10318}", list, len,
                                        CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT) != CR_SUCCESS)
        return 2;

    for (wchar_t* id = list; *id; id += wcslen(id) + 1) {
        wchar_t up[512];

        wcsncpy(up, id, 511);
        up[511] = 0;
        _wcsupr(up);

        if (wcsstr(up, argv[1])) {
            if (CM_Locate_DevNodeW(&inst, id, CM_LOCATE_DEVNODE_NORMAL) == CR_SUCCESS) {
                printf("disk %ls\n", id);
                break;
            }
        }
    }

    if (!inst) {
        printf("EJECT_FAILED no disk with serial %ls\n", argv[1]);
        return 2;
    }

    // eject the nearest removable ancestor (for USB storage: the USB device)
    for (int depth = 0; depth < 8; depth++) {
        ULONG status, problem;
        DEVINST parent;

        if (CM_Get_DevNode_Status(&status, &problem, inst, 0) == CR_SUCCESS && (status & DN_REMOVABLE))
            break;

        if (CM_Get_Parent(&parent, inst, 0) != CR_SUCCESS)
            break;
        inst = parent;
    }

    {
        wchar_t id[512];
        PNP_VETO_TYPE veto = PNP_VetoTypeUnknown;
        wchar_t veto_name[MAX_PATH] = L"";

        if (CM_Get_Device_IDW(inst, id, 512, 0) == CR_SUCCESS)
            printf("ejecting %ls\n", id);

        cr = CM_Request_Device_EjectW(inst, &veto, veto_name, MAX_PATH, 0);

        if (cr == CR_SUCCESS && veto == PNP_VetoTypeUnknown) {
            printf("EJECT_OK\n");
            return 0;
        }

        if (veto != PNP_VetoTypeUnknown || cr == CR_REMOVE_VETOED) {
            printf("EJECT_VETOED %ls %ls\n", (unsigned)veto < sizeof(veto_names) / sizeof(veto_names[0]) ? veto_names[veto] : L"?",
                   veto_name[0] ? veto_name : L"-");
            return 1;
        }

        printf("EJECT_FAILED %lu\n", (unsigned long)cr);
        return 2;
    }
}
