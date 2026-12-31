/*
 * SPDX-License-Identifier: MIT
 */

#include "base_viewmodel.h"

#include "vault.h"

#include <algorithm>
#include <cctype>
#include <ctime>

namespace viewmodel {
namespace {
constexpr int64_t kClockSuspectBefore = 1735689600;  // 2025-01-01 UTC
constexpr size_t kPinMin = 4;
constexpr size_t kPinMax = 8;
} // namespace

BaseViewModel::BaseViewModel()
    : title_subject_(model_.app_title()),
      dark_mode_subject_(model_.dark_mode()),
      current_page_subject_(static_cast<int>(model_.current_page())),
      quit_requested_subject_(false),
      vault_path_(vault::default_vault_path()) {
    model_.pin_stage = vault::exists(vault_path_) ? model::PinStage::Unlock
                                                  : model::PinStage::Create;
}

BaseViewModel::~BaseViewModel() = default;

lv_subject_t* BaseViewModel::title_subject() { return title_subject_.native(); }
lv_subject_t* BaseViewModel::dark_mode_subject() { return dark_mode_subject_.native(); }
lv_subject_t* BaseViewModel::current_page_subject() { return current_page_subject_.native(); }
lv_subject_t* BaseViewModel::quit_requested_subject() { return quit_requested_subject_.native(); }

bool BaseViewModel::is_dark_mode() const { return model_.dark_mode(); }

void BaseViewModel::set_dark_mode(bool enabled) {
    model_.set_dark_mode(enabled);
    dark_mode_subject_.set(enabled);
    changed();
}

model::AppPage BaseViewModel::current_page() const { return model_.current_page(); }

void BaseViewModel::request_quit() {
    persist_if_dirty();
    quit_requested_subject_.set(true);
}

int64_t BaseViewModel::now_seconds() const {
    return static_cast<int64_t>(std::time(nullptr)) + model_.clock_offset_seconds;
}

bool BaseViewModel::clock_suspect() const {
    return static_cast<int64_t>(std::time(nullptr)) < kClockSuspectBefore;
}

void BaseViewModel::changed() { ++revision_; }

void BaseViewModel::set_page(model::AppPage page) {
    model_.set_current_page(page);
    current_page_subject_.set(static_cast<int>(page));
    changed();
}

bool BaseViewModel::persist() {
    vault::VaultData data;
    data.accounts = model_.accounts;
    data.clock_offset_seconds = model_.clock_offset_seconds;
    std::string error;
    if (!vault::save(vault_path_, pin_, data, error)) {
        model_.error = error;
        changed();
        return false;
    }
    offset_dirty_ = false;
    return true;
}

void BaseViewModel::persist_if_dirty() {
    if (offset_dirty_ && !pin_.empty()) persist();
}

bool BaseViewModel::submit_pin() {
    if (model_.pin_input.size() < kPinMin) {
        model_.error = "PIN needs 4-8 digits";
        changed();
        return true;
    }
    if (model_.pin_stage == model::PinStage::Create) {
        model_.pin_first = model_.pin_input;
        model_.pin_input.clear();
        model_.pin_stage = model::PinStage::Confirm;
        model_.error.clear();
        changed();
        return true;
    }
    if (model_.pin_stage == model::PinStage::Confirm) {
        if (model_.pin_input != model_.pin_first) {
            model_.pin_input.clear();
            model_.pin_first.clear();
            model_.pin_stage = model::PinStage::Create;
            model_.error = "PINs did not match, try again";
            changed();
            return true;
        }
        pin_ = model_.pin_input;
        model_.pin_input.clear();
        model_.pin_first.clear();
        model_.accounts.clear();
        model_.clock_offset_seconds = 0;
        if (!persist()) return true;  // error already set; stay on unlock page
        model_.error.clear();
        set_page(model::AppPage::List);
        return true;
    }
    // Unlock
    vault::VaultData data;
    std::string error;
    const auto status = vault::load(vault_path_, model_.pin_input, data, error);
    if (status != vault::Status::Ok) {
        model_.pin_input.clear();
        model_.error = status == vault::Status::NotFound ? "vault missing" : "wrong PIN";
        changed();
        return true;
    }
    pin_ = model_.pin_input;
    model_.pin_input.clear();
    model_.accounts = data.accounts;
    model_.clock_offset_seconds = data.clock_offset_seconds;
    model_.selected = 0;
    model_.error.clear();
    set_page(model::AppPage::List);
    return true;
}

bool BaseViewModel::submit_add() {
    const std::string& secret_field = model_.add_fields[2];
    totp::Account account;
    std::string lower = secret_field;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    if (lower.rfind("otpauth://", 0) == 0) {
        std::string error;
        if (!totp::parse_otpauth(secret_field, account, error)) {
            model_.error = error;
            changed();
            return true;
        }
        if (!model_.add_fields[0].empty()) account.issuer = model_.add_fields[0];
        if (!model_.add_fields[1].empty()) account.name = model_.add_fields[1];
    } else {
        if (!totp::normalize_secret(secret_field, account.secret_b32)) {
            model_.error = "invalid base32 secret";
            changed();
            return true;
        }
        account.issuer = model_.add_fields[0];
        account.name = model_.add_fields[1];
        if (account.issuer.empty()) account.issuer = "Account";
        if (account.name.empty()) account.name = account.issuer;
    }
    model_.accounts.push_back(account);
    if (!persist()) {
        model_.accounts.pop_back();
        return true;
    }
    model_.selected = static_cast<int>(model_.accounts.size()) - 1;
    model_.add_fields = {};
    model_.add_focus = 0;
    model_.error.clear();
    set_page(model::AppPage::List);
    return true;
}

bool BaseViewModel::handle_key(uint32_t key, bool long_pressed) {
    if (long_pressed) return false;
    const auto page = model_.current_page();

    if (page == model::AppPage::Unlock) {
        if (key >= '0' && key <= '9') {
            if (model_.pin_input.size() < kPinMax) {
                model_.pin_input.push_back(char(key));
                model_.error.clear();
                changed();
            }
            return true;
        }
        if (key == LV_KEY_BACKSPACE || key == LV_KEY_DEL) {
            if (!model_.pin_input.empty()) model_.pin_input.pop_back();
            changed();
            return true;
        }
        if (key == LV_KEY_ENTER) return submit_pin();
        if (key == LV_KEY_ESC) {
            request_quit();
            return true;
        }
        return false;
    }

    if (page == model::AppPage::List) {
        const int count = static_cast<int>(model_.accounts.size());
        if (key == 'w' || key == 'W' || key == LV_KEY_UP) {
            if (count > 0) model_.selected = (model_.selected + count - 1) % count;
            changed();
            return true;
        }
        if (key == 's' || key == 'S' || key == LV_KEY_DOWN) {
            if (count > 0) model_.selected = (model_.selected + 1) % count;
            changed();
            return true;
        }
        if (key == LV_KEY_LEFT || key == LV_KEY_RIGHT) {
            model_.clock_offset_seconds += key == LV_KEY_RIGHT ? 1 : -1;
            model_.clock_offset_seconds =
                std::clamp(model_.clock_offset_seconds, -300, 300);
            offset_dirty_ = true;
            changed();
            return true;
        }
        if (key == LV_KEY_ENTER && count > 0) {
            persist_if_dirty();
            set_page(model::AppPage::BigCode);
            return true;
        }
        if (key == 'a' || key == 'A') {
            model_.add_fields = {};
            model_.add_focus = 0;
            model_.error.clear();
            set_page(model::AppPage::Add);
            return true;
        }
        if ((key == 'd' || key == 'D') && count > 0) {
            set_page(model::AppPage::DeleteConfirm);
            return true;
        }
        if (key == LV_KEY_ESC) {
            request_quit();
            return true;
        }
        return false;
    }

    if (page == model::AppPage::BigCode) {
        if (key == LV_KEY_ESC || key == LV_KEY_ENTER) {
            set_page(model::AppPage::List);
            return true;
        }
        if (key == 'w' || key == 'W' || key == LV_KEY_UP ||
            key == 's' || key == 'S' || key == LV_KEY_DOWN) {
            const int count = static_cast<int>(model_.accounts.size());
            if (count > 0) {
                const bool up = key == 'w' || key == 'W' || key == LV_KEY_UP;
                model_.selected = (model_.selected + (up ? count - 1 : 1)) % count;
            }
            changed();
            return true;
        }
        return false;
    }

    if (page == model::AppPage::Add) {
        if (key == LV_KEY_ESC) {
            model_.error.clear();
            set_page(model::AppPage::List);
            return true;
        }
        if (key == LV_KEY_BACKSPACE || key == LV_KEY_DEL) {
            auto& field = model_.add_fields[model_.add_focus];
            if (!field.empty()) field.pop_back();
            changed();
            return true;
        }
        if (key == LV_KEY_NEXT || key == '\t') {
            model_.add_focus = (model_.add_focus + 1) % 3;
            changed();
            return true;
        }
        if (key == LV_KEY_ENTER) {
            if (model_.add_focus < 2) {
                ++model_.add_focus;
                changed();
                return true;
            }
            return submit_add();
        }
        if (key >= 32 && key <= 126) {
            auto& field = model_.add_fields[model_.add_focus];
            const size_t limit = model_.add_focus == 2 ? 256 : 32;
            if (field.size() < limit) {
                field.push_back(char(key));
                model_.error.clear();
                changed();
            }
            return true;
        }
        return false;
    }

    if (page == model::AppPage::DeleteConfirm) {
        if (key == 'y' || key == 'Y' || key == LV_KEY_ENTER) {
            if (!model_.accounts.empty()) {
                const auto removed = model_.accounts[model_.selected];
                model_.accounts.erase(model_.accounts.begin() + model_.selected);
                if (!persist()) {
                    model_.accounts.insert(model_.accounts.begin() + model_.selected, removed);
                    set_page(model::AppPage::List);
                    return true;
                }
                if (model_.selected >= static_cast<int>(model_.accounts.size())) {
                    model_.selected = std::max(0, static_cast<int>(model_.accounts.size()) - 1);
                }
            }
            set_page(model::AppPage::List);
            return true;
        }
        if (key == 'n' || key == 'N' || key == LV_KEY_ESC) {
            set_page(model::AppPage::List);
            return true;
        }
        return false;
    }

    return false;
}

} // namespace viewmodel
