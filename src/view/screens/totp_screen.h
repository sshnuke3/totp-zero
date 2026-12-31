/*
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include "base_screen.h"

#include <cstdint>

namespace screen {

// Single screen hosting the PIN / list / big-code / add / delete states;
// the state machine lives in the view model, this class only renders it
// and rebuilds when the view-model revision or the current second changes.
class TotpScreen : public BaseScreen {
public:
    TotpScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~TotpScreen() override;

private:
    void build_content(lv_obj_t* content) override;
    void rebuild();
    static void timer_cb(lv_timer_t* timer);

    lv_obj_t* content_{nullptr};
    lv_timer_t* timer_{nullptr};
    uint32_t seen_revision_ = 0;
    int64_t seen_second_ = -1;
};

} // namespace screen
