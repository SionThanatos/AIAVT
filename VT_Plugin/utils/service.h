#pragma once
#include <string>
#include <windows.h>

namespace Utils {
    namespace service {
        bool RegisterAndStart(const std::string& driverPath);
        bool StopAndRemove(const std::string& driverPath);
    }
}
