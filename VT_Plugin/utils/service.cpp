#include "service.h"
#include <iostream>

namespace Utils {
    namespace service {

        bool RegisterAndStart(const std::string& driverPath) {
            const std::string serviceName = "SafeShell"; // Matches VT_Plugin usage
            const std::string displayName = "SafeShell Service";

            SC_HANDLE hSCManager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
            if (!hSCManager) return false;

            SC_HANDLE hService = CreateServiceA(
                hSCManager,
                serviceName.c_str(),
                displayName.c_str(),
                SERVICE_START | DELETE | SERVICE_STOP,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_IGNORE,
                driverPath.c_str(),
                NULL, NULL, NULL, NULL, NULL
            );

            if (!hService) {
                hService = OpenServiceA(hSCManager, serviceName.c_str(), SERVICE_START | DELETE | SERVICE_STOP);
                if (!hService) {
                    CloseServiceHandle(hSCManager);
                    return false;
                }
            }

            StartServiceA(hService, 0, NULL);
            CloseServiceHandle(hService);
            CloseServiceHandle(hSCManager);
            return true;
        }

        bool StopAndRemove(const std::string& driverPath) {
            const std::string serviceName = "SafeShell";
            SC_HANDLE hSCManager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
            if (!hSCManager) return false;

            SC_HANDLE hService = OpenServiceA(hSCManager, serviceName.c_str(), SERVICE_STOP | DELETE);
            if (!hService) {
                CloseServiceHandle(hSCManager);
                return false;
            }

            SERVICE_STATUS status;
            ControlService(hService, SERVICE_CONTROL_STOP, &status);
            DeleteService(hService);

            CloseServiceHandle(hService);
            CloseServiceHandle(hSCManager);
            return true;
        }
    }
}
