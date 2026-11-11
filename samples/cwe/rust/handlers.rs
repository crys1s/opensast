// Intentionally vulnerable actix-web handlers used to check CWE coverage. Do not deploy.
use actix_web::{web, HttpRequest, HttpResponse};
use std::process::Command;

async fn search(pool: web::Data<PgPool>, q: web::Query<SearchParams>) -> HttpResponse {
    let sql = format!("SELECT * FROM users WHERE name = '{}'", q.name);
    let rows = sqlx::query(&sql).fetch_all(pool.get_ref()).await;          // CWE-89
    HttpResponse::Ok().finish()
}

async fn ping(q: web::Query<PingParams>) -> HttpResponse {
    let out = Command::new("ping").arg("-c").arg("1").arg(&q.host).output();  // CWE-78
    HttpResponse::Ok().finish()
}

async fn download(path: web::Path<String>) -> HttpResponse {
    let data = std::fs::read_to_string(format!("/srv/files/{}", path));   // CWE-22
    HttpResponse::Ok().finish()
}

async fn fetch(q: web::Query<FetchParams>) -> HttpResponse {
    let resp = reqwest::get(&q.url).await;                                  // CWE-918
    HttpResponse::Ok().finish()
}

async fn go(q: web::Query<NextParams>) -> Redirect {
    Redirect::to(q.next.clone())                                            // CWE-601
}

async fn directory(q: web::Query<UserParams>, ldap: web::Data<Ldap>) -> HttpResponse {
    let filter = format!("(uid={})", q.uid);
    let rs = ldap.search("dc=example,dc=com", Scope::Subtree, &filter, vec!["cn"]).await;  // CWE-90
    HttpResponse::Ok().finish()
}

async fn lookup(q: web::Query<UserParams>) -> HttpResponse {
    let expr = format!("//user[name='{}']", q.uid);
    let v = evaluate_xpath(&doc, &expr);                                    // CWE-643
    HttpResponse::Ok().finish()
}

fn raw(bytes: &[u8]) -> u32 {
    unsafe { std::mem::transmute::<[u8; 4], u32>([bytes[0], bytes[1], bytes[2], bytes[3]]) }  // CWE-676
}
