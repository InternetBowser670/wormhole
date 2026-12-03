#include "auth/auth.hpp"
#include "meter/meter.hpp"
#include "store/db.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

int g_failures = 0;

void fail(const std::string& message) {
  std::cout << "FAIL " << message << std::endl;
  ++g_failures;
}

std::string read_trim(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw std::runtime_error("missing fixture " + path.string());
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  std::string data = buffer.str();
  while (!data.empty() &&
         (data.back() == '\n' || data.back() == '\r' || data.back() == ' ' || data.back() == '\t')) {
    data.pop_back();
  }
  return data;
}

std::string flip_signature(std::string jwt) {
  const auto dot = jwt.rfind('.');
  if (dot == std::string::npos || dot + 1 >= jwt.size()) {
    throw std::runtime_error("jwt has no signature");
  }
  jwt[dot + 1] = jwt[dot + 1] == 'A' ? 'B' : 'A';
  return jwt;
}

std::string corrupt_modulus(std::string jwks) {
  const auto mark = jwks.find("\"n\":\"");
  if (mark == std::string::npos || mark + 5 >= jwks.size()) {
    throw std::runtime_error("jwks has no modulus");
  }
  const auto index = mark + 5;
  jwks[index] = jwks[index] == 'A' ? 'B' : 'A';
  return jwks;
}

wormhole::auth::VerifyResult verify(const std::string& jwt, const std::string& jwks, std::string_view issuer,
                                    std::string_view audience) {
  wormhole::auth::VerifyInput input;
  input.jwt = jwt;
  input.jwks_json = jwks;
  input.issuer = std::string(issuer);
  input.audience = std::string(audience);
  input.now = std::chrono::system_clock::time_point{std::chrono::seconds{1700000000}};
  return wormhole::auth::verify_id_token(input);
}

void expect_accept(const wormhole::auth::VerifyResult& result, const char* subject, const char* email,
                   const char* name, const char* line) {
  if (result.code != wormhole::auth::Code::ok || result.identity.subject != subject ||
      result.identity.email != email || result.identity.name != name) {
    fail(std::string(line) + " got " + wormhole::auth::code_name(result.code) + " subject=" +
         result.identity.subject + " email=" + result.identity.email + " name=" + result.identity.name);
    return;
  }
  std::cout << line << std::endl;
}

void expect_code(const wormhole::auth::VerifyResult& result, wormhole::auth::Code code, const char* line) {
  if (result.code != code) {
    fail(std::string(line) + " got " + wormhole::auth::code_name(result.code));
    return;
  }
  std::cout << line << std::endl;
}

bool contains(std::string_view text, std::string_view needle) { return text.find(needle) != std::string_view::npos; }

wormhole::auth::Config test_config() {
  wormhole::auth::Config config;
  config.client_id = "test-client";
  config.client_secret = "test-secret";
  config.redirect_uri = "http://127.0.0.1/auth/google/callback";
  config.issuer = "";
  return config;
}

const std::chrono::system_clock::time_point k_now{std::chrono::seconds{1700000000}};

wormhole::auth::FinishResult finish(wormhole::store::Db& db, const wormhole::auth::Config& config,
                                    std::string_view cookie_state, std::string_view query_state,
                                    const std::string& jwt, const std::string& jwks) {
  return wormhole::auth::finish_sign_in(db, config, cookie_state, query_state, jwt, jwks, k_now);
}

struct TempDir {
  std::filesystem::path path;
  ~TempDir() {
    std::error_code error;
    std::filesystem::remove_all(path, error);
  }
};

void check_render(const wormhole::store::Db::EmbedderIdentity& admin) {
  const std::string logged_out = wormhole::auth::render_logged_out();
  if (contains(logged_out, "ada@embedder.test") || contains(logged_out, "unlimited-grant") ||
      !contains(logged_out, "Sign in with Google")) {
    fail("render_logged_out leaked a signed-in control or dropped the sign-in link");
  }

  wormhole::store::Db::EmbedderIdentity other;
  other.subject = "sub-other";
  other.email = "other@embedder.test";
  other.name = "Other";
  other.unlimited = false;
  other.balance = 12;
  wormhole::store::UserAccount listed;
  listed.id = "listed-user";
  listed.embedder_id = "sub-admin";
  listed.remaining = 3;
  listed.consumed = 1;
  const std::vector<wormhole::store::EmbedderIdentity> embedders{admin, other};
  const std::vector<wormhole::store::UserAccount> users{listed};
  const std::vector<std::string> admins{"ada@embedder.test"};

  const std::string admin_page =
      wormhole::auth::render_signed_in(admin, true, "csrf-test", embedders, users, admins);
  const auto grant_at = admin_page.find("id=\"unlimited-grant\"");
  const auto grant_end = admin_page.find("</form>", grant_at);
  const auto directory_at = admin_page.find("id=\"account-directory\"");
  if (!contains(admin_page, admin.email) || !contains(admin_page, "unlimited-grant") ||
      !contains(admin_page, "other@embedder.test") || !contains(admin_page, "account-directory") ||
      !contains(admin_page, "user-directory") || !contains(admin_page, "listed-user") ||
      !contains(admin_page, "Save remaining bytes") || !contains(admin_page, "admin-list") ||
      !contains(admin_page, "Grant admin") || !contains(admin_page, "Revoke admin") ||
      grant_at == std::string::npos ||
      grant_end == std::string::npos || directory_at == std::string::npos || directory_at < grant_end) {
    fail("render_signed_in admin page missing the directory or nested it in the grant form");
  }

  wormhole::store::Db::EmbedderIdentity member;
  member.subject = "sub-member";
  member.email = "moe@embedder.test";
  member.name = "Moe";
  member.unlimited = false;
  member.balance = 0;
  const std::string member_page =
      wormhole::auth::render_signed_in(member, false, "csrf-test", embedders, users, admins);
  if (!contains(member_page, "moe@embedder.test") || contains(member_page, "unlimited-grant") ||
      contains(member_page, "account-directory") || contains(member_page, "user-directory") ||
      contains(member_page, "admin-list") || contains(member_page, "Grant admin") ||
      contains(member_page, "Revoke admin") || contains(member_page, "ada@embedder.test") ||
      contains(member_page, "other@embedder.test") || contains(member_page, "listed-user") ||
      contains(member_page, "Save remaining bytes")) {
    fail("render_signed_in member page missing the email or exposed the account directory");
  }
}

void check_may_start(wormhole::store::Db& db, const std::string& subject) {
  if (!db.set_unlimited(subject, true)) {
    fail("set_unlimited did not update the upsert row");
    return;
  }
  db.seed_user("meter-user", subject, 4);
  const auto open = db.budgets("meter-user", subject);
  if (open.user_remaining != 4 || open.embedder_remaining != 0 || !wormhole::meter::may_start(open)) {
    fail("may_start should allow a positive user when the embedder is unlimited and the balance is 0");
    return;
  }
  std::cout << "may_start_unlimited=yes" << std::endl;

  db.seed_user("meter-zero", subject, 0);
  const auto closed = db.budgets("meter-zero", subject);
  if (closed.user_remaining != 0 || wormhole::meter::may_start(closed)) {
    fail("may_start should refuse a user remaining of 0 even when unlimited is on");
    return;
  }
  std::cout << "may_start_user_zero=no" << std::endl;
}

void run_db(const std::filesystem::path& fixtures) {
  const std::string jwks = read_trim(fixtures / "jwks.json");
  const std::string admin = read_trim(fixtures / "admin.jwt");
  const std::string admin_updated = read_trim(fixtures / "admin_updated.jwt");
  const std::string bad_sig = flip_signature(admin);
  const auto config = test_config();

  TempDir temp;
  temp.path = std::filesystem::temp_directory_path() /
              ("wormhole-auth-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  std::filesystem::create_directories(temp.path);
  const auto db_path = temp.path / "auth.sqlite";

  {
    wormhole::store::Db db(db_path.string());
    if (db.count_embedders() != 0) {
      fail("fresh database was not empty");
      return;
    }

    const auto started = wormhole::auth::begin_sign_in(db, config, k_now);
    if (started.state.empty() || !contains(started.location, "prompt=select_account")) {
      fail("begin_sign_in returned an empty state or omitted prompt=select_account");
      return;
    }
    const auto mismatched = finish(db, config, started.state, started.state + "x", admin, jwks);
    if (mismatched.code != wormhole::auth::Code::state_mismatch || db.count_embedders() != 0) {
      fail(std::string("state mismatch got ") + wormhole::auth::code_name(mismatched.code));
      return;
    }
    std::cout << "state_mismatch rejected" << std::endl;

    const auto other = wormhole::auth::begin_sign_in(db, config, k_now);
    const auto forged = finish(db, config, other.state, other.state, bad_sig, jwks);
    if (forged.code != wormhole::auth::Code::bad_signature || db.count_embedders() != 0) {
      fail(std::string("bad signature finish got ") + wormhole::auth::code_name(forged.code));
      return;
    }

    const auto created = finish(db, config, started.state, started.state, admin, jwks);
    if (created.code != wormhole::auth::Code::ok || created.embedder.subject != "sub-admin" ||
        created.embedder.email != "ada@embedder.test" || created.embedder.name != "Ada Lovelace" ||
        created.embedder.admin || db.count_embedders() != 1) {
      fail(std::string("admin finish got ") + wormhole::auth::code_name(created.code));
      return;
    }
  }

  wormhole::store::Db::EmbedderIdentity updated;
  {
    wormhole::store::Db db(db_path.string());
    const auto row = db.get_embedder("sub-admin");
    if (!row || row->subject != "sub-admin" || row->email != "ada@embedder.test" || row->name != "Ada Lovelace" ||
        row->admin) {
      fail("reopen did not keep Ada Lovelace");
      return;
    }
    std::cout << "reopen subject=" << row->subject << " email=" << row->email << std::endl;

    const auto again = wormhole::auth::begin_sign_in(db, config, k_now);
    const auto refreshed = finish(db, config, again.state, again.state, admin_updated, jwks);
    const auto rows = db.count_embedders();
    const auto after = db.get_embedder("sub-admin");
    if (refreshed.code != wormhole::auth::Code::ok || !after || rows != 1 ||
        after->email != "ada.updated@embedder.test" || after->name != "Ada Lovelace") {
      fail("omitted name wiped the stored name or inserted a second embedder");
      return;
    }
    std::cout << "update subject=" << after->subject << " email=" << after->email << " rows=" << rows << std::endl;

    const auto kept = db.upsert_google_embedder(after->subject, after->email, "");
    const auto still = db.get_embedder("sub-admin");
    if (db.count_embedders() != 1 || kept.name != "Ada Lovelace" || !still || still->name != "Ada Lovelace" ||
        still->email != "ada.updated@embedder.test") {
      fail("upsert of an empty name wiped Ada Lovelace");
      return;
    }

    if (db.is_saved_admin("sub-admin", "ada.updated@embedder.test") || still->admin) {
      fail("sign-in stored an admin");
      return;
    }
    db.remember_admin("not-an-embedder@embedder.test");
    if (db.get_embedder("not-an-embedder@embedder.test")) {
      fail("remember_admin inserted an embedder");
      return;
    }
    db.forget_admin("not-an-embedder@embedder.test");
    db.remember_admin("Ada.Updated@embedder.test");
    const auto listed_again = wormhole::auth::begin_sign_in(db, config, k_now);
    const auto listed_finish = finish(db, config, listed_again.state, listed_again.state, admin_updated, jwks);
    const auto listed_row = db.get_embedder("sub-admin");
    if (listed_finish.code != wormhole::auth::Code::ok || !listed_row || !listed_row->admin ||
        !db.is_saved_admin("sub-admin", "ada.updated@embedder.test")) {
      fail("a listed email did not stay admin across sign-in");
      return;
    }
    std::cout << "admin_saved=1" << std::endl;

    db.seed_embedder("sub-other", 1);
    const auto denied = wormhole::auth::grant_admin(db, "sub-member", "sub-other", true);
    const auto other_untouched = db.get_embedder("sub-other");
    if (denied != wormhole::auth::GrantCode::forbidden || !other_untouched || other_untouched->admin) {
      fail("member grant_admin stored an admin");
      return;
    }
    if (db.set_admin("missing-embedder", true) || db.get_embedder("missing-embedder")) {
      fail("set_admin inserted an embedder");
      return;
    }
    const auto appointed = wormhole::auth::grant_admin(db, "sub-admin", "sub-other", true);
    const auto other_admin = db.get_embedder("sub-other");
    if (appointed != wormhole::auth::GrantCode::applied || !other_admin || !other_admin->admin ||
        !db.is_saved_admin("sub-other", "")) {
      fail("grant_admin did not store the admin");
      return;
    }
    const auto cleared_admin = wormhole::auth::grant_admin(db, "sub-admin", "sub-other", false);
    const auto other_cleared = db.get_embedder("sub-other");
    if (cleared_admin != wormhole::auth::GrantCode::applied || !other_cleared || other_cleared->admin ||
        db.is_saved_admin("sub-other", "")) {
      fail("grant_admin did not clear the admin");
      return;
    }

    const auto forbidden = wormhole::auth::grant_unlimited(db, "sub-member", "sub-admin", true);
    const auto untouched = db.get_embedder("sub-admin");
    if (forbidden != wormhole::auth::GrantCode::forbidden || !untouched || untouched->unlimited) {
      fail("member grant changed the unlimited flag");
      return;
    }
    std::cout << "non_admin grant_bit=0" << std::endl;

    const auto applied = wormhole::auth::grant_unlimited(db, "sub-admin", "sub-admin", true);
    const auto granted = db.get_embedder("sub-admin");
    if (applied != wormhole::auth::GrantCode::applied || !granted || !granted->unlimited) {
      fail("admin grant did not set unlimited");
      return;
    }
    std::cout << "admin grant_bit=1" << std::endl;
    updated = *granted;
  }

  {
    wormhole::store::Db db(db_path.string());
    const auto row = db.get_embedder("sub-admin");
    if (!row || !row->unlimited || !row->admin) {
      fail("reopen lost unlimited or admin");
      return;
    }
    std::cout << "reopen grant_bit=1" << std::endl;
    const auto revoked = wormhole::auth::grant_unlimited(db, "sub-admin", "sub-admin", false);
    const auto after = db.get_embedder("sub-admin");
    if (revoked != wormhole::auth::GrantCode::applied || !after || after->unlimited) {
      fail("revoke did not clear unlimited");
      return;
    }
    std::cout << "revoke grant_bit=0" << std::endl;
  }

  {
    wormhole::store::Db db(db_path.string());
    const auto row = db.get_embedder("sub-admin");
    if (!row || row->unlimited || row->balance != 0 || !row->admin) {
      fail("reopen did not keep unlimited cleared, admin saved, and balance 0");
      return;
    }
    std::cout << "reopen grant_bit=0" << std::endl;
    db.seed_user("listed-user", "sub-admin", 9);
    if (!db.set_user_remaining("listed-user", 3)) {
      fail("set_user_remaining did not update the stored user");
      return;
    }
    const auto users = db.list_users();
    const wormhole::store::UserAccount* found = nullptr;
    for (const auto& user : users) {
      if (user.id == "listed-user") found = &user;
    }
    if (found == nullptr || found->remaining != 3 || found->consumed != 0 || found->embedder_id != "sub-admin") {
      fail("list_users did not return the updated remaining bytes");
      return;
    }
    if (db.set_user_remaining("missing-user", 1) || db.set_user_remaining("listed-user", -1)) {
      fail("set_user_remaining inserted a user or accepted a negative remaining");
      return;
    }
    bool missing = false;
    bool still = false;
    for (const auto& user : db.list_users()) {
      if (user.id == "missing-user") missing = true;
      if (user.id == "listed-user" && user.remaining == 3 && user.consumed == 0) still = true;
    }
    if (missing || !still) {
      fail("remaining update did not stick");
      return;
    }
    std::cout << "user_remaining=3" << std::endl;
    check_render(updated);
    check_may_start(db, row->subject);
  }
}

void run(int argc, char** argv) {
  const std::filesystem::path fixtures = argc >= 2 ? std::filesystem::path(argv[1])
                                                   : std::filesystem::path("server/tests/auth/fixtures");
  const std::string jwks = read_trim(fixtures / "jwks.json");
  const std::string admin = read_trim(fixtures / "admin.jwt");
  const std::string local = read_trim(fixtures / "local.jwt");
  const std::string evil = read_trim(fixtures / "evil.jwt");
  const std::string badaud = read_trim(fixtures / "badaud.jwt");
  const std::string expired = read_trim(fixtures / "expired.jwt");
  const std::string member = read_trim(fixtures / "member.jwt");
  const std::string admin_updated = read_trim(fixtures / "admin_updated.jwt");

  expect_accept(verify(admin, jwks, "", "test-client"), "sub-admin", "ada@embedder.test", "Ada Lovelace",
                "accept subject=sub-admin email=ada@embedder.test");
  expect_accept(verify(local, jwks, "https://issuer.test", "test-client"), "sub-local", "local@embedder.test", "Local",
                "override_accept subject=sub-local email=local@embedder.test");
  expect_code(verify(local, jwks, "", "test-client"), wormhole::auth::Code::bad_issuer, "non_google_issuer rejected");
  expect_code(verify(evil, jwks, "", "test-client"), wormhole::auth::Code::bad_issuer, "bad_issuer rejected");
  expect_code(verify(flip_signature(admin), jwks, "", "test-client"), wormhole::auth::Code::bad_signature,
              "bad_signature rejected");
  expect_code(verify(admin, corrupt_modulus(jwks), "", "test-client"), wormhole::auth::Code::bad_signature,
              "bad_signature rejected");
  expect_code(verify(badaud, jwks, "", "test-client"), wormhole::auth::Code::bad_audience, "bad_audience rejected");
  expect_code(verify(expired, jwks, "", "test-client"), wormhole::auth::Code::expired, "expired rejected");

  const auto member_result = verify(member, jwks, "", "test-client");
  if (member_result.code != wormhole::auth::Code::ok || member_result.identity.subject != "sub-member" ||
      member_result.identity.email != "moe@embedder.test" || member_result.identity.name != "Moe") {
    fail(std::string("member fixture got ") + wormhole::auth::code_name(member_result.code));
  }
  const auto updated_result = verify(admin_updated, jwks, "", "test-client");
  if (updated_result.code != wormhole::auth::Code::ok || updated_result.identity.email != "ada.updated@embedder.test" ||
      !updated_result.identity.name.empty()) {
    fail("admin_updated fixture should omit the name");
  }

  run_db(fixtures);
}

}  // namespace

int main(int argc, char** argv) {
  try {
    run(argc, argv);
  } catch (const std::exception& ex) {
    std::cout << "FAIL " << ex.what() << std::endl;
    return 1;
  }
  return g_failures == 0 ? 0 : 1;
}
