#include "zygote_recovery.hpp"

#include "logging.hpp"
#include "main.hpp"
#include "utils.hpp"
#include "zygote_abi.hpp"

void ZygoteRecovery::tick(ZygoteAbiManager &abi) {
    if (!active()) return;
    std::set<pid_t> idle;
    for (auto pid : abi.recovery_candidates()) {
        if (is_zygote_idle(pid)) idle.insert(pid);
    }
    const auto attempt = observe(Clock::now(), std::move(idle));
    if (!attempt) return;
    LOGI("recovering missed zygote after consecutive idle poll observations");
    const auto result = abi.rearm(nullptr, true);
    complete(*attempt, result, abi.has_pending_injections() || !abi.recovery_candidates().empty());
    LOGI("bounded zygote recovery result: %s", rearm_result_name(result));
}
