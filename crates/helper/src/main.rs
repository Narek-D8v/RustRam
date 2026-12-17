use rustram_helper::pipe_server;
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut pipe: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--pipe" && i + 1 < args.len() {
            pipe = Some(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    // Preferred mode: protected named pipe with a DACL limited to the
    // current user. No request is ever read from a predictable temp file.
    let response = if let Some(pipe) = pipe {
        pipe_server::serve(&pipe)
    } else {
        // Manual debugging mode: JSON on stdin, response on stdout. This
        // cannot be reached through invoke() and carries no elevation by
        // itself (the helper has no requireAdministrator manifest).
        let mut buf = String::new();
        let _ = std::io::stdin().read_to_string(&mut buf);
        match serde_json::from_str::<rustram_helper::HelperRequest>(&buf) {
            Ok(req) => rustram_helper::execute(&req),
            Err(e) => rustram_helper::HelperResponse::err(format!(
                "неизвестная или некорректная команда helper: {}",
                e
            )),
        }
    };

    println!(
        "{}",
        serde_json::to_string(&response).unwrap_or_else(|_| {
            r#"{"ok":false,"message":"не удалось сериализовать ответ"}"#.to_string()
        })
    );
}
