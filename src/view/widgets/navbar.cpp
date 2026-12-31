/*
 * SPDX-License-Identifier: MIT
 */

#include "navbar.h"

#include "asset_manager.h"
#include "bindings.h"
#include "theme.h"

namespace view::widgets {
namespace {

const char* hints_for(model::AppPage page) {
    switch (page) {
        case model::AppPage::Unlock:
            return "0-9 PIN   Enter OK   Esc quit";
        case model::AppPage::List:
            return "W/S move  Enter code  A add  D del  Esc quit";
        case model::AppPage::BigCode:
            return "W/S switch   Esc back";
        case model::AppPage::Add:
            return "Type  Enter next/save  Esc cancel";
        case model::AppPage::DeleteConfirm:
            return "Y delete   N keep";
    }
    return "";
}

} // namespace

NavBar::NavBar(lv_obj_t* parent, viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseWidgets(parent), view_model_(view_model), assets_(assets) {}

NavBar::~NavBar() {
    if (page_observer_) {
        lv_observer_remove(page_observer_);
        page_observer_ = nullptr;
    }
}

void NavBar::build() {
    if (core_obj_) return;
    core_obj_ = lv_obj_create(parent_);
    lv_obj_remove_style_all(core_obj_);
    lv_obj_set_size(core_obj_, LV_PCT(100), kNavBarHeight);
    lv_obj_align(core_obj_, LV_ALIGN_BOTTOM_MID, 0, 0);
    lv_obj_clear_flag(core_obj_, LV_OBJ_FLAG_SCROLLABLE);
    reactive::bind_theme(core_obj_, view_model_.dark_mode_subject(), reactive::ThemeRole::Bar);

    hint_label_ = lv_label_create(core_obj_);
    const lv_font_t* font = assets_.load_standard_font(12, app::StandardFontWeight::Regular);
    lv_obj_set_style_text_font(hint_label_, font ? font : &lv_font_montserrat_12, 0);
    lv_obj_center(hint_label_);
    reactive::bind_theme(hint_label_, view_model_.dark_mode_subject(), reactive::ThemeRole::Text);

    page_observer_ = reactive::observe_obj(core_obj_, view_model_.current_page_subject(),
                                           update_hints_cb, this);
    update_hints();
}

void NavBar::update_hints() {
    if (hint_label_) {
        lv_label_set_text(hint_label_, hints_for(view_model_.current_page()));
    }
}

void NavBar::update_hints_cb(lv_observer_t* observer, lv_subject_t* subject) {
    LV_UNUSED(subject);
    auto* nav_bar = static_cast<NavBar*>(lv_observer_get_user_data(observer));
    if (nav_bar) nav_bar->update_hints();
}

} // namespace view::widgets
