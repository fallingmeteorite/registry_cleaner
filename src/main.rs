#![windows_subsystem = "windows"]

mod app;
mod registry_delete;
mod registry_search;
mod ui;

use app::CleanerApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    {
        // 防递归：若当前进程已是从提权重启而来，直接跳过检查
        if std::env::var("CLEANER_ELEVATED").is_err() {
            if !app::is_running_as_admin() {
                std::env::set_var("CLEANER_ELEVATED", "1");

                if app::relaunch_as_admin() {
                    // 管理员进程已启动，退出当前普通权限实例
                    std::process::exit(0);
                } else {
                    // 用户拒绝 UAC 或提权失败
                    std::env::remove_var("CLEANER_ELEVATED");
                    app::show_elevation_failed_and_exit();
                }
            }
        }
        std::env::remove_var("CLEANER_ELEVATED");
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([920.0, 640.0])
            .with_min_inner_size([720.0, 460.0])
            .with_title("简易注册表清理工具"),
        ..Default::default()
    };

    eframe::run_native(
        "registry-cleaner",
        options,
        Box::new(|cc| {
            ui::setup_fonts(&cc.egui_ctx);
            ui::setup_style(&cc.egui_ctx);
            Ok(Box::new(CleanerApp::new()))
        }),
    )
}