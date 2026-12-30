//! The macOS menu bar.

use tauri::menu::{Menu, MenuItem, MenuItemKind};
use tauri::{AppHandle, Builder, Wry};

const QUIT: &str = "quit";

/// Tauri's default menu, except that "Quit" (Cmd+Q) asks before changes to
/// opened files are lost: the predefined item ends the app at once.
pub fn add(builder: Builder<Wry>) -> Builder<Wry> {
    builder.menu(menu).on_menu_event(|app, e| {
        if e.id() == QUIT {
            crate::opened::request_quit(app);
        }
    })
}

fn menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::default(app)?;
    // The first submenu is the application's, and its last item is "Quit".
    if let Some(MenuItemKind::Submenu(own)) = menu.items()?.first() {
        if let Some(last) = own.items()?.len().checked_sub(1) {
            own.remove_at(last)?;
        }
        own.append(&MenuItem::with_id(app, QUIT, "Quit Cohort", true, Some("Cmd+Q"))?)?;
    }
    Ok(menu)
}
