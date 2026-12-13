/***************************************************************************
 *
 * Copyright (C) 2018-2026 - ZmartZone Holding BV
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

// the Apache headers first: on Windows, check.h (through check_liboauth2.h)
// defines pid_t as a macro, which would break the typedef of it in apr.h
#include "oauth2/apache.h"
#include "oauth2/mem.h"

#include <http_core.h>

#include "check_liboauth2.h"

#include <check.h>

static apr_pool_t *pool = NULL;
static request_rec *request = NULL;
static oauth2_log_t *_log = 0;

static request_rec *setup_request(apr_pool_t *pool)
{
	// const unsigned int kIdx = 0;
	// const unsigned int kEls = kIdx + 1;
	request_rec *request =
	    (request_rec *)apr_pcalloc(pool, sizeof(request_rec));

	request->pool = pool;

	request->headers_in = apr_table_make(request->pool, 0);
	request->headers_out = apr_table_make(request->pool, 0);
	request->err_headers_out = apr_table_make(request->pool, 0);
	request->subprocess_env = apr_table_make(request->pool, 0);

	apr_table_set(request->headers_in, "Host", "www.example.com");
	apr_table_set(request->headers_in, "OIDC_foo", "some-value");
	apr_table_set(request->headers_in, "Cookie",
		      "foo=bar; "
		      "oauth2_openidc_session"
		      "=0123456789abcdef; baz=zot");

	request->server = apr_pcalloc(request->pool, sizeof(struct server_rec));
	request->server->process =
	    apr_pcalloc(request->pool, sizeof(struct process_rec));
	request->server->process->pool = request->pool;
	request->connection =
	    apr_pcalloc(request->pool, sizeof(struct conn_rec));
	request->connection->bucket_alloc =
	    apr_bucket_alloc_create(request->pool);
	request->connection->local_addr =
	    apr_pcalloc(request->pool, sizeof(apr_sockaddr_t));

	apr_pool_userdata_set("https", "scheme", NULL, request->pool);
	request->server->server_hostname = "www.example.com";
	request->connection->local_addr->port = 443;
	request->unparsed_uri = "/bla?foo=bar&param1=value1";
	request->args = "foo=bar&param1=value1";
	apr_uri_parse(request->pool,
		      "https://www.example.com/bla?foo=bar&param1=value1",
		      &request->parsed_uri);
	/*
		auth_openidc_module.module_index = kIdx;
		oidc_cfg *cfg = oidc_create_server_config(request->pool,
	   request->server); cfg->provider.issuer = "https://idp.example.com";
		cfg->provider.authorization_endpoint_url =
				"https://idp.example.com/authorize";
		cfg->provider.scope = "openid";
		cfg->provider.client_id = "client_id";
		cfg->provider.token_binding_policy =
	   OIDC_TOKEN_BINDING_POLICY_OPTIONAL; cfg->redirect_uri =
	   "https://www.example.com/protected/";

		oidc_dir_cfg *d_cfg = oidc_create_dir_config(request->pool,
	   NULL);
	*/
	/*
		request->server->module_config = apr_pcalloc(request->pool,
				sizeof(ap_conf_vector_t *) * kEls);
		request->per_dir_config = apr_pcalloc(request->pool,
				sizeof(ap_conf_vector_t *) * kEls);
	*/
	/*
		ap_set_module_config(request->server->module_config,
	   &auth_openidc_module, cfg);
		ap_set_module_config(request->per_dir_config,
	   &auth_openidc_module, d_cfg);

		cfg->crypto_passphrase = "12345678901234567890123456789012";
		cfg->cache = &oidc_cache_shm;
		cfg->cache_cfg = NULL;
		cfg->cache_shm_size_max = 500;
		cfg->cache_shm_entry_size_max = 16384 + 255 + 17;
		cfg->cache_encrypt = 1;
		if (cfg->cache->post_config(request->server) != OK) {
			printf("cfg->cache->post_config failed!\n");
			exit(-1);
		}
	*/
	return request;
}

static void check_apache_log_request(oauth2_log_sink_t *sink,
				     const char *filename, unsigned long line,
				     const char *function,
				     oauth2_log_level_t level, const char *msg)
{
	oauth2_log(_log, filename, line, function, level, "%s", msg);
}

static void setup(void)
{
	_log = oauth2_init(OAUTH2_LOG_TRACE1, 0);

	apr_initialize();
	apr_pool_create(&pool, NULL);
	request = setup_request(pool);
}

static void teardown(void)
{
	apr_pool_destroy(pool);
	apr_terminate();

	oauth2_shutdown(_log);
}

START_TEST(test_apache_cfg_srv_merge)
{
	oauth2_apache_cfg_srv_t *base = NULL, *add = NULL, *merged = NULL;

	base = oauth2_apache_cfg_srv_create(pool, request->server,
					    check_apache_log_request);
	add = oauth2_apache_cfg_srv_create(pool, request->server,
					   check_apache_log_request);
	merged = oauth2_apache_cfg_srv_merge(pool, base, add);
	ck_assert_ptr_ne(merged, NULL);

	// the merged config used to get the server_rec as its log callback
	ck_assert_ptr_eq(oauth2_log_sink_callback_get(merged->sink),
			 check_apache_log_request);
	ck_assert_ptr_eq(oauth2_log_sink_ctx_get(merged->sink),
			 request->server);

	oauth2_error(merged->log, "logging through the merged config");
}
END_TEST

START_TEST(test_apache_request_state)
{
	json_error_t err;
	const char *s_claims = "{ \"sub\": \"joe\" }";
	json_t *in_claims = NULL, *out_claims = NULL;
	const char *key = "C";
	char *value = NULL;
	oauth2_apache_request_ctx_t *ctx = NULL;

	ctx = oauth2_apache_request_context(request, check_apache_log_request,
					    "check_apache");
	in_claims = json_loads(s_claims, 0, &err);

	oauth2_apache_request_state_set_json(ctx, key, in_claims);

	oauth2_apache_request_state_get_json(ctx, key, &out_claims);
	ck_assert_ptr_ne(out_claims, NULL);

	oauth2_json_string_get(_log, out_claims, "sub", &value, NULL);
	ck_assert_ptr_ne(value, NULL);
	ck_assert_str_eq(value, "joe");
	oauth2_mem_free(value);

	json_decref(in_claims);
	json_decref(out_claims);
}
END_TEST

START_TEST(test_apache_authz_match_claim)
{
	json_error_t err;
	oauth2_apache_request_ctx_t *ctx = NULL;
	const char *s_claims = "{ \"sub\": \"joe\" }";
	json_t *claims = NULL;
	bool rc = false;

	ctx = oauth2_apache_request_context(request, check_apache_log_request,
					    "check_apache");
	claims = json_loads(s_claims, 0, &err);

	rc = oauth2_apache_authz_match_claim(ctx, "sub:joe", claims);
	ck_assert_int_eq(rc, true);

	rc = oauth2_apache_authz_match_claim(ctx, "sub:hans", claims);
	ck_assert_int_eq(rc, false);

	json_decref(claims);
}
END_TEST

START_TEST(test_apache_authz_match_claim_expr)
{
	json_error_t err;
	oauth2_apache_request_ctx_t *ctx = NULL;
	const char *s_claims = "{ \"scope\": \"one, two, three, four, five\", "
			       "\"scopes\": [ \"one\", \"two\", \"three\" ] }";
	json_t *claims = NULL;
	bool rc = false;

	ctx = oauth2_apache_request_context(request, check_apache_log_request,
					    "check_apache");
	claims = json_loads(s_claims, 0, &err);

	rc = oauth2_apache_authz_match_claim(ctx, "scope~(^|\\s)(one)($|\\s|,)",
					     claims);
	ck_assert_int_eq(rc, true);

	rc = oauth2_apache_authz_match_claim(
	    ctx, "scope~(^|\\s)(four)($|\\s|,)", claims);
	ck_assert_int_eq(rc, true);

	rc = oauth2_apache_authz_match_claim(
	    ctx, "scope~(^|\\s)(five)($|\\s|,)", claims);
	ck_assert_int_eq(rc, true);

	rc = oauth2_apache_authz_match_claim(ctx, "scope~(^|\\s)(six)($|\\s|,)",
					     claims);
	ck_assert_int_eq(rc, false);

	rc = oauth2_apache_authz_match_claim(ctx, "scopes~^three$", claims);
	ck_assert_int_eq(rc, true);

	rc = oauth2_apache_authz_match_claim(ctx, "scopes~^four", claims);
	ck_assert_int_eq(rc, false);

	json_decref(claims);
}
END_TEST

START_TEST(test_apache_authorize)
{
	json_error_t err;
	oauth2_apache_request_ctx_t *ctx = NULL;
	const char *s_claims = "{ \"sub\": \"joe\" }";
	json_t *claims = NULL;
	authz_status rc = AUTHZ_DENIED;

	ctx = oauth2_apache_request_context(request, check_apache_log_request,
					    "check_apache");
	claims = json_loads(s_claims, 0, &err);

	rc = oauth2_apache_authorize(ctx, claims, "sub:hans",
				     oauth2_apache_authz_match_claim);
	ck_assert_int_eq(rc, AUTHZ_DENIED_NO_USER);

	request->user = "joe";
	rc = oauth2_apache_authorize(ctx, claims, "sub:hans",
				     oauth2_apache_authz_match_claim);
	ck_assert_int_eq(rc, AUTHZ_DENIED);

	rc = oauth2_apache_authorize(ctx, claims, "sub:joe",
				     oauth2_apache_authz_match_claim);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);

	json_decref(claims);
}
END_TEST

START_TEST(test_apache_target_pass)
{
	json_error_t err;
	oauth2_apache_request_ctx_t *ctx = NULL;
	oauth2_cfg_target_pass_t *target_pass = NULL;
	// "Cem Özdemir": the "Ö" is U+00D6, i.e. 0xc3 0x96 in UTF-8
	const char *s_claims = "{ \"sub\": \"joe\", \"name\": \"Cem "
			       "\xc3\x96zdemir\" }";
	json_t *claims = NULL;
	char *rv = NULL;

	ctx = oauth2_apache_request_context(request, check_apache_log_request,
					    "check_apache");
	claims = json_loads(s_claims, 0, &err);
	ck_assert_ptr_ne(claims, NULL);

	target_pass = oauth2_cfg_target_pass_init(_log);

	// by default a claim value is converted to ISO-8859-1 so that it is a
	// valid HTTP header field value
	oauth2_apache_target_pass(ctx, target_pass, NULL, claims);
	ck_assert_str_eq(
	    apr_table_get(request->headers_in, "OAUTH2_CLAIM_name"),
	    "Cem \xd6zdemir");
	ck_assert_str_eq(
	    apr_table_get(request->subprocess_env, "OAUTH2_CLAIM_name"),
	    "Cem \xd6zdemir");

	rv = oauth2_cfg_set_target_pass_options(_log, target_pass,
						"encoding=base64url");
	ck_assert_ptr_eq(rv, NULL);
	oauth2_apache_target_pass(ctx, target_pass, NULL, claims);
	ck_assert_str_eq(
	    apr_table_get(request->headers_in, "OAUTH2_CLAIM_name"),
	    "Q2VtIMOWemRlbWly");

	// "none" restores the pre-2.3.1 behaviour of copying the claim value
	// verbatim
	rv = oauth2_cfg_set_target_pass_options(_log, target_pass,
						"encoding=none");
	ck_assert_ptr_eq(rv, NULL);
	oauth2_apache_target_pass(ctx, target_pass, NULL, claims);
	ck_assert_str_eq(
	    apr_table_get(request->headers_in, "OAUTH2_CLAIM_name"),
	    "Cem \xc3\x96zdemir");

	// US-ASCII values are unaffected by any of this
	ck_assert_str_eq(apr_table_get(request->headers_in, "OAUTH2_CLAIM_sub"),
			 "joe");

	oauth2_cfg_target_pass_free(_log, target_pass);
	json_decref(claims);
}
END_TEST

START_TEST(test_apache_http_response_set)
{
	bool rc = false;
	oauth2_http_response_t *response = NULL;

	response = oauth2_http_response_init(_log);

	rc = oauth2_apache_http_response_set(_log, response, request);
	ck_assert_int_eq(rc, true);

	oauth2_http_response_free(_log, response);
}
END_TEST

/*
 * post_config, without the oauth2_init() of the fixture above: the hook
 * calls it itself and the parent cleanup it registers calls
 * oauth2_shutdown(), as in a server
 */

static module check_apache_module;
static int check_apache_parent_cleanups = 0;

static void check_apache_log_none(oauth2_log_sink_t *sink, const char *filename,
				  unsigned long line, const char *function,
				  oauth2_log_level_t level, const char *msg)
{
}

static apr_status_t check_apache_parent_cleanup(void *data)
{
	check_apache_parent_cleanups++;
	return oauth2_apache_parent_cleanup(data, &check_apache_module,
					    "check_apache");
}

static void setup_post_config(void)
{
	apr_initialize();
	apr_pool_create(&pool, NULL);
	request = setup_request(pool);
	request->server->module_config = apr_pcalloc(pool, sizeof(void *));
	ap_set_module_config(request->server->module_config,
			     &check_apache_module,
			     oauth2_apache_cfg_srv_create(
				 pool, request->server, check_apache_log_none));
	check_apache_parent_cleanups = 0;
}

static void teardown_post_config(void)
{
	oauth2_check_apache_main_state_set(AP_SQ_MS_RUN_MPM);
	apr_pool_destroy(pool);
	apr_terminate();
}

static int check_apache_post_config(int main_state)
{
	apr_pool_t *pconf = NULL;
	int rc = OK;

	apr_pool_create(&pconf, pool);
	oauth2_check_apache_main_state_set(main_state);
	rc = oauth2_apache_post_config(
	    pconf, pool, pool, request->server, &check_apache_module,
	    "check_apache", check_apache_parent_cleanup, apr_pool_cleanup_null);
	// runs the parent cleanup, if the hook registered it
	apr_pool_destroy(pconf);
	return rc;
}

// a module that the server did not have when it started, loaded by a
// (graceful) restart: httpd runs the hook once on a restart, so its first
// call has to initialize
START_TEST(test_apache_post_config_loaded_by_restart)
{
	ck_assert_int_eq(check_apache_post_config(AP_SQ_MS_CREATE_CONFIG), OK);
	ck_assert_int_eq(check_apache_parent_cleanups, 1);
}
END_TEST

// the pass at startup that only checks the configuration is skipped, the
// real one is not
START_TEST(test_apache_post_config_skips_pre_config)
{
	ck_assert_int_eq(check_apache_post_config(AP_SQ_MS_CREATE_PRE_CONFIG),
			 OK);
	ck_assert_int_eq(check_apache_parent_cleanups, 0);
	ck_assert_int_eq(check_apache_post_config(AP_SQ_MS_CREATE_CONFIG), OK);
	ck_assert_int_eq(check_apache_parent_cleanups, 1);
}
END_TEST

Suite *oauth2_check_apache_suite()
{
	Suite *s = suite_create("apache");
	TCase *c = tcase_create("core");

	tcase_add_checked_fixture(c, setup, teardown);

	tcase_add_test(c, test_apache_cfg_srv_merge);
	tcase_add_test(c, test_apache_request_state);
	tcase_add_test(c, test_apache_authz_match_claim);
	tcase_add_test(c, test_apache_authz_match_claim_expr);
	tcase_add_test(c, test_apache_authorize);
	tcase_add_test(c, test_apache_target_pass);
	tcase_add_test(c, test_apache_http_response_set);

	suite_add_tcase(s, c);

	c = tcase_create("post_config");
	tcase_add_checked_fixture(c, setup_post_config, teardown_post_config);
	tcase_add_test(c, test_apache_post_config_loaded_by_restart);
	tcase_add_test(c, test_apache_post_config_skips_pre_config);
	suite_add_tcase(s, c);

	return s;
}
