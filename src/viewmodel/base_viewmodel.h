/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_model.h"
#include "subjects.h"

#include "lvgl.h"

#include <cstdint>
#include <string>

namespace viewmodel {

class BaseViewModel {
public:
    BaseViewModel();
    ~BaseViewModel();

    BaseViewModel(const BaseViewModel&) = delete;
    BaseViewModel& operator=(const BaseViewModel&) = delete;

    lv_subject_t* title_subject();
    lv_subject_t* dark_mode_subject();
    lv_subject_t* current_page_subject();
    lv_subject_t* quit_requested_subject();

    bool is_dark_mode() const;
    void set_dark_mode(bool enabled);
    model::AppPage current_page() const;
    void request_quit();

    const model::BaseModel& model() const { return model_; }
    // Bumped on every state change; the screen polls it and rebuilds.
    uint32_t revision() const { return revision_; }

    // Route one key (printable ASCII or LV_KEY_*). Returns true if consumed.
    bool handle_key(uint32_t key, bool long_pressed);

    int64_t now_seconds() const;       // system time + manual offset
    bool clock_suspect() const;        // system time before 2025: likely unset

private:
    void changed();
    void set_page(model::AppPage page);
    bool submit_pin();
    bool submit_add();
    bool persist();                    // save vault with the unlocked PIN
    void persist_if_dirty();

    model::BaseModel model_;
    reactive::StringSubject<32> title_subject_;
    reactive::BoolSubject dark_mode_subject_;
    reactive::IntSubject current_page_subject_;
    reactive::BoolSubject quit_requested_subject_;

    std::string vault_path_;
    std::string pin_;                  // held in memory only, after unlock
    bool offset_dirty_ = false;
    uint32_t revision_ = 1;
};

} // namespace viewmodel
