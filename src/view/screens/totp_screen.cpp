/*
 * SPDX-License-Identifier: MIT
 */

#include "totp_screen.h"

#include "asset_manager.h"
#include "theme.h"
#include "totp_core.h"

#include <algorithm>
#include <string>

namespace screen {
namespace {

// Preview palette (totp-zero-prep design): dark #0D1117, green accent.
constexpr uint32_t kBg = 0x0D1117;
constexpr uint32_t kPanel = 0x161B22;
constexpr uint32_t kSelected = 0x1F3A5F;
constexpr uint32_t kText = 0xE6EDF3;
constexpr uint32_t kMuted = 0x8B949E;
constexpr uint32_t kAccent = 0x3FB950;
constexpr uint32_t kWarn = 0xD29922;
constexpr uint32_t kError = 0xF85149;

struct Colors {
    lv_color_t bg, panel, selected, text, muted, accent, warn, error;
};

Colors colors_for(bool dark) {
    if (dark) {
        return {lv_color_hex(kBg), lv_color_hex(kPanel), lv_color_hex(kSelected),
                lv_color_hex(kText), lv_color_hex(kMuted), lv_color_hex(kAccent),
                lv_color_hex(kWarn), lv_color_hex(kError)};
    }
    const auto p = view::palette(false);
    return {p.background, p.surface, lv_color_hex(0xD6E4F5), p.text,
            p.text_disabled, p.success, p.warning, p.error};
}

lv_obj_t* make_label(lv_obj_t* parent, const std::string& text, const lv_font_t* font,
                     lv_color_t color) {
    auto* label = lv_label_create(parent);
    lv_label_set_text(label, text.c_str());
    lv_obj_set_style_text_font(label, font, 0);
    lv_obj_set_style_text_color(label, color, 0);
    lv_label_set_long_mode(label, LV_LABEL_LONG_DOT);
    return label;
}

lv_obj_t* make_box(lv_obj_t* parent, int32_t w, int32_t h) {
    auto* box = lv_obj_create(parent);
    lv_obj_remove_style_all(box);
    lv_obj_set_size(box, w, h);
    lv_obj_clear_flag(box, LV_OBJ_FLAG_SCROLLABLE);
    return box;
}

} // namespace

TotpScreen::TotpScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

TotpScreen::~TotpScreen() {
    if (timer_) {
        lv_timer_delete(timer_);
        timer_ = nullptr;
    }
}

void TotpScreen::timer_cb(lv_timer_t* timer) {
    auto* screen = static_cast<TotpScreen*>(lv_timer_get_user_data(timer));
    if (!screen || !screen->content_ || !lv_obj_is_valid(screen->content_)) return;
    const uint32_t revision = screen->view_model().revision();
    const int64_t second = screen->view_model().now_seconds();
    if (revision != screen->seen_revision_ || second != screen->seen_second_) {
        screen->seen_revision_ = revision;
        screen->seen_second_ = second;
        screen->rebuild();
    }
}

void TotpScreen::build_content(lv_obj_t* content) {
    content_ = content;
    lv_obj_set_style_bg_color(content, colors_for(view_model().is_dark_mode()).bg, 0);
    lv_obj_set_style_bg_opa(content, LV_OPA_COVER, 0);
    seen_revision_ = view_model().revision();
    seen_second_ = view_model().now_seconds();
    rebuild();
    timer_ = lv_timer_create(timer_cb, 200, this);
}

void TotpScreen::rebuild() {
    if (!content_ || !lv_obj_is_valid(content_)) return;
    lv_obj_clean(content_);
    const auto& vm = view_model();
    const auto& model = vm.model();
    const Colors c = colors_for(vm.is_dark_mode());
    lv_obj_set_style_bg_color(content_, c.bg, 0);

    auto font = [this](uint32_t size, const lv_font_t* fallback) {
        auto* f = assets().load_standard_font(size);
        return f ? f : fallback;
    };
    const lv_font_t* f10 = font(10, &lv_font_montserrat_10);
    const lv_font_t* f12 = font(12, &lv_font_montserrat_12);
    const lv_font_t* f14 = font(14, &lv_font_montserrat_14);
    const lv_font_t* f20 = font(20, &lv_font_montserrat_20);
    const lv_font_t* f28 = font(28, &lv_font_montserrat_28);

    const int64_t now = vm.now_seconds();
    const auto page = model.current_page();

    auto countdown_bar = [&](lv_obj_t* parent, int32_t y, const totp::Account& account) {
        const int left = totp::seconds_left(account, now);
        auto* bar = lv_bar_create(parent);
        lv_obj_set_size(bar, 262, 6);
        lv_obj_set_pos(bar, 8, y);
        lv_bar_set_range(bar, 0, account.period);
        lv_bar_set_value(bar, left, LV_ANIM_OFF);
        lv_obj_set_style_bg_color(bar, c.panel, LV_PART_MAIN);
        lv_obj_set_style_bg_color(bar, left <= 5 ? c.warn : c.accent, LV_PART_INDICATOR);
        lv_obj_set_style_radius(bar, 3, LV_PART_MAIN);
        lv_obj_set_style_radius(bar, 3, LV_PART_INDICATOR);
        auto* label = make_label(parent, std::to_string(left) + "s", f12,
                                 left <= 5 ? c.warn : c.accent);
        lv_obj_set_pos(label, 278, y - 4);
    };

    if (page == model::AppPage::Unlock) {
        const char* title = model.pin_stage == model::PinStage::Create
                                ? "Create PIN (4-8 digits)"
                                : model.pin_stage == model::PinStage::Confirm
                                      ? "Confirm PIN"
                                      : "Enter PIN";
        auto* title_label = make_label(content_, title, f14, c.text);
        lv_obj_align(title_label, LV_ALIGN_TOP_MID, 0, 10);
        std::string dots;
        for (size_t i = 0; i < model.pin_input.size(); ++i) dots += "* ";
        if (dots.empty()) dots = "- - - -";
        auto* dots_label = make_label(content_, dots, f28, c.accent);
        lv_obj_align(dots_label, LV_ALIGN_CENTER, 0, 2);
        if (!model.error.empty()) {
            auto* err = make_label(content_, model.error, f12, c.error);
            lv_obj_align(err, LV_ALIGN_BOTTOM_MID, 0, -6);
        }
        return;
    }

    if (page == model::AppPage::List) {
        if (model.accounts.empty()) {
            auto* empty = make_label(content_, "No accounts yet", f14, c.text);
            lv_obj_align(empty, LV_ALIGN_CENTER, 0, -12);
            auto* hint = make_label(content_, "Press A to add one", f12, c.muted);
            lv_obj_align(hint, LV_ALIGN_CENTER, 0, 8);
        } else {
            const auto& selected = model.accounts[model.selected];
            countdown_bar(content_, 6, selected);
            if (vm.clock_suspect()) {
                auto* warn = make_label(content_, "CLOCK NOT SET - codes may be wrong",
                                        f10, c.warn);
                lv_obj_set_pos(warn, 8, 15);
            } else if (model.clock_offset_seconds != 0) {
                auto* offset = make_label(
                    content_,
                    "offset " + std::string(model.clock_offset_seconds > 0 ? "+" : "") +
                        std::to_string(model.clock_offset_seconds) + "s (Left/Right)",
                    f10, c.muted);
                lv_obj_set_pos(offset, 8, 15);
            }
            const int visible = 3;
            int start = std::clamp(model.selected - 1, 0,
                                   std::max(0, static_cast<int>(model.accounts.size()) - visible));
            for (int row = 0; row < visible; ++row) {
                const int index = start + row;
                if (index >= static_cast<int>(model.accounts.size())) break;
                const auto& account = model.accounts[index];
                const int32_t y = 27 + row * 27;
                if (index == model.selected) {
                    auto* bg = make_box(content_, 308, 26);
                    lv_obj_set_pos(bg, 6, y - 1);
                    lv_obj_set_style_bg_color(bg, c.selected, 0);
                    lv_obj_set_style_bg_opa(bg, LV_OPA_COVER, 0);
                    lv_obj_set_style_radius(bg, 6, 0);
                }
                auto* issuer = make_label(content_, account.issuer, f14, c.text);
                lv_obj_set_width(issuer, 150);
                lv_obj_set_pos(issuer, 12, y);
                auto* name = make_label(content_, account.name, f10, c.muted);
                lv_obj_set_width(name, 150);
                lv_obj_set_pos(name, 12, y + 15);
                const std::string code =
                    totp::group_digits(totp::code_at(account, now));
                auto* code_label = make_label(content_, code, f20,
                                              index == model.selected ? c.text : c.muted);
                lv_obj_align(code_label, LV_ALIGN_TOP_RIGHT, -12, y + 1);
            }
        }
        if (!model.error.empty()) {
            auto* err = make_label(content_, model.error, f10, c.error);
            lv_obj_align(err, LV_ALIGN_BOTTOM_MID, 0, -2);
        }
        return;
    }

    if (page == model::AppPage::BigCode && !model.accounts.empty()) {
        const auto& account = model.accounts[model.selected];
        auto* issuer = make_label(content_, account.issuer + "  " + account.name, f14, c.text);
        lv_obj_set_width(issuer, 300);
        lv_obj_set_style_text_align(issuer, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_align(issuer, LV_ALIGN_TOP_MID, 0, 4);
        auto* code = make_label(content_,
                                totp::group_digits(totp::code_at(account, now)), f28, c.text);
        lv_obj_align(code, LV_ALIGN_CENTER, 0, -4);
        countdown_bar(content_, 76, account);
        const std::string next =
            "next " + totp::group_digits(totp::code_at(account, now + account.period));
        auto* next_label = make_label(content_, next, f12, c.muted);
        lv_obj_align(next_label, LV_ALIGN_BOTTOM_MID, 0, -4);
        return;
    }

    if (page == model::AppPage::Add) {
        const char* labels[3] = {"Issuer", "Name", "Secret / otpauth URI"};
        for (int i = 0; i < 3; ++i) {
            const int32_t y = 4 + i * 32;
            if (i == model.add_focus) {
                auto* bg = make_box(content_, 308, 30);
                lv_obj_set_pos(bg, 6, y - 1);
                lv_obj_set_style_bg_color(bg, c.panel, 0);
                lv_obj_set_style_bg_opa(bg, LV_OPA_COVER, 0);
                lv_obj_set_style_radius(bg, 6, 0);
                lv_obj_set_style_border_color(bg, c.accent, 0);
                lv_obj_set_style_border_width(bg, 1, 0);
            }
            auto* label = make_label(content_, labels[i], f10, c.muted);
            lv_obj_set_pos(label, 12, y);
            std::string value = model.add_fields[i];
            if (value.size() > 38) value = "..." + value.substr(value.size() - 35);
            if (i == model.add_focus) value += "_";
            auto* value_label = make_label(content_, value.empty() ? " " : value, f14, c.text);
            lv_obj_set_width(value_label, 296);
            lv_obj_set_pos(value_label, 12, y + 12);
        }
        if (!model.error.empty()) {
            auto* err = make_label(content_, model.error, f10, c.error);
            lv_obj_align(err, LV_ALIGN_BOTTOM_MID, 0, -1);
        }
        return;
    }

    if (page == model::AppPage::DeleteConfirm && !model.accounts.empty()) {
        const auto& account = model.accounts[model.selected];
        auto* title = make_label(content_, "Delete this account?", f14, c.text);
        lv_obj_align(title, LV_ALIGN_TOP_MID, 0, 16);
        auto* which = make_label(content_, account.issuer + "  " + account.name, f14, c.warn);
        lv_obj_set_width(which, 300);
        lv_obj_set_style_text_align(which, LV_TEXT_ALIGN_CENTER, 0);
        lv_obj_align(which, LV_ALIGN_CENTER, 0, 0);
        auto* hint = make_label(content_, "Y / Enter delete    N / Esc keep", f12, c.muted);
        lv_obj_align(hint, LV_ALIGN_BOTTOM_MID, 0, -10);
        return;
    }
}

} // namespace screen
