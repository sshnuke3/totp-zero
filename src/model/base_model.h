/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "totp_core.h"

#include <array>
#include <string>
#include <vector>

namespace model {

enum class AppPage {
    Unlock = 0,
    List = 1,
    BigCode = 2,
    Add = 3,
    DeleteConfirm = 4,
};

enum class PinStage {
    Create,   // no vault yet: choose a PIN
    Confirm,  // re-enter the new PIN
    Unlock,   // vault exists: enter PIN to decrypt
};

class BaseModel {
public:
    const char* app_title() const;

    bool dark_mode() const;
    void set_dark_mode(bool enabled);

    AppPage current_page() const;
    void set_current_page(AppPage page);

    // Vault / account state (populated after unlock).
    std::vector<totp::Account> accounts;
    int selected = 0;
    int clock_offset_seconds = 0;

    // PIN entry state.
    PinStage pin_stage = PinStage::Unlock;
    std::string pin_input;
    std::string pin_first;

    // Add-account form: issuer, name, secret-or-otpauth-URI.
    std::array<std::string, 3> add_fields;
    int add_focus = 0;

    std::string error;

private:
    bool dark_mode_ = true;
    AppPage current_page_ = AppPage::Unlock;
};

} // namespace model
