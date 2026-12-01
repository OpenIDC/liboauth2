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

#include "check_liboauth2.h"
#include "http_server.h"
#include "oauth2/jose.h"
#include "oauth2/mem.h"
#include "oauth2/oauth2.h"
#include "oauth2_int.h"
#include <check.h>
#include <stdlib.h>

static oauth2_log_t *_log = 0;

void oauth2_check_oauth2_cleanup()
{
}

static void setup(void)
{
	_log = oauth2_init(OAUTH2_LOG_TRACE1, 0);
}

static void teardown(void)
{
	oauth2_shutdown(_log);
}

START_TEST(test_oauth2_verify_clone)
{
	oauth2_cfg_token_verify_t *src = NULL, *dst = NULL;
	char *rv = NULL;

	rv = oauth2_cfg_token_verify_add_options(_log, &src, "plain",
						 "mysecret", NULL);
	ck_assert_ptr_eq(rv, NULL);

	dst = oauth2_cfg_token_verify_clone(_log, src);

	oauth2_cfg_token_verify_free(_log, dst);
	oauth2_cfg_token_verify_free(_log, src);
}
END_TEST

static void test_oauth_auth_clone(oauth2_cfg_endpoint_auth_t *src)
{
	bool rc = false;
	oauth2_cfg_endpoint_auth_t *dst = NULL;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_nv_list_t *params = NULL;

	params = oauth2_nv_list_init(_log);
	ctx = oauth2_http_call_ctx_init(_log);

	dst = oauth2_cfg_endpoint_auth_clone(_log, src);
	ck_assert_ptr_ne(dst, NULL);
	rc = oauth2_http_ctx_auth_add(_log, ctx, dst, params);
	ck_assert_int_eq(rc, true);

	oauth2_nv_list_free(_log, params);
	oauth2_cfg_endpoint_auth_free(_log, dst);
	oauth2_http_call_ctx_free(_log, ctx);
}

START_TEST(test_oauth2_auth_client_secret_basic)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	char *rv = NULL;
	//	const char *str = NULL;

	// TODO: make the actual call
	ctx = oauth2_http_call_ctx_init(_log);
	params = oauth2_nv_list_init(_log);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_basic",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_id", "myclient");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_basic",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_secret", "mysecret");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_basic",
					  params, NULL);
	ck_assert_ptr_eq(rv, NULL);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_CLIENT_SECRET_BASIC,
			 oauth2_cfg_endpoint_auth_type(auth));

	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, NULL);
	ck_assert_int_eq(rc, true);

	test_oauth_auth_clone(auth);

	//	str = oauth2_http_call_ctx_hdr_get(_log, ctx, "Authorization");
	//	ck_assert_ptr_ne(str, NULL);
	//	ck_assert_str_eq(str, "bXljbGllbnQ6bXlzZWNyZXQ=");

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

START_TEST(test_oauth2_auth_client_secret_post)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	oauth2_nv_list_t *post = NULL;
	char *rv = NULL;
	const char *str = NULL;

	ctx = oauth2_http_call_ctx_init(_log);
	params = oauth2_nv_list_init(_log);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_post",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_id", "myclient");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_post",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_secret", "mysecret");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_post",
					  params, NULL);
	ck_assert_ptr_eq(rv, NULL);

	post = oauth2_nv_list_init(_log);
	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, post);
	ck_assert_int_eq(rc, true);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_CLIENT_SECRET_POST,
			 oauth2_cfg_endpoint_auth_type(auth));

	str = oauth2_nv_list_get(_log, post, "client_id");
	ck_assert_ptr_ne(str, NULL);
	ck_assert_str_eq(str, "myclient");
	str = oauth2_nv_list_get(_log, post, "client_secret");
	ck_assert_ptr_ne(str, NULL);
	ck_assert_str_eq(str, "mysecret");
	oauth2_nv_list_free(_log, post);

	test_oauth_auth_clone(auth);

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

START_TEST(test_oauth2_auth_client_secret_jwt)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	oauth2_nv_list_t *post = NULL;
	char *rv = NULL;
	const char *str = NULL;

	ctx = oauth2_http_call_ctx_init(_log);
	params = oauth2_nv_list_init(_log);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_jwt",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_id", "myclient");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_jwt",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_secret",
			   "0123456789abcdef0123456789abcdef");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_jwt",
					  params, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "aud", "myaud");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_secret_jwt",
					  params, NULL);
	ck_assert_ptr_eq(rv, NULL);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_CLIENT_SECRET_JWT,
			 oauth2_cfg_endpoint_auth_type(auth));

	post = oauth2_nv_list_init(_log);
	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, post);
	ck_assert_int_eq(rc, true);
	str = oauth2_nv_list_get(_log, post, "client_assertion_type");
	ck_assert_ptr_ne(str, NULL);
	ck_assert_str_eq(
	    str, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
	str = oauth2_nv_list_get(_log, post, "client_assertion");
	ck_assert_ptr_ne(str, NULL);
	ck_assert(strncmp(str, "eyJhbGciO", strlen("eyJhbGciO")) == 0);
	oauth2_nv_list_free(_log, post);

	test_oauth_auth_clone(auth);

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

START_TEST(test_oauth2_auth_private_key_jwt)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	oauth2_nv_list_t *post = NULL;
	char *rv = NULL;
	const char *str = NULL;
	const char *s_jwk = NULL;

	s_jwk =
	    "{"
	    "\"kty\" : \"RSA\","
	    "\"n\": "
	    "\"ym7jipmB37CgdonwGFVRuZmRfCl3lVh91fmm5CXHcNlUFZNR3D6Q9r63PpGRnfSs"
	    "X3dOweh8BXd2AJ3mxvcE4z9xH--tA5EaOGI7IVF0Ip_"
	    "i3flGg85xOADlb8rX3ez1NqkqMVJeeJypKhCCDNfvu_"
	    "MXSdPLglU969YQF5xKAK8VFRfI6EfxxrZ_3Dvt2CKDV4LTPPJe9KI2_"
	    "LuLQFBJ3MzlCTVxY6gyaljrWaDq7q5Lt3GB1KYS0Yd8COEQwsclOLm0Tddhg4cle-"
	    "DfaTMi7xsTZsPKyac5x17Y4N4isHhZULuWHX7o1bs809xcj-_-YCRq6C61je_"
	    "mzFhuF4pczw\","
	    "\"e\": \"AQAB\","
	    "\"d\": "
	    "\"qvxW_"
	    "e8DoCnUn8uLHUKTsS1hkXqFI4SHZYFl0jeG6m7ncwHolxvR3ljg9tyGHuFX55sizu7"
	    "MMuHgrkyxbUWgv0ILD2qmvOiHOTDfuRjP-58JRW0UfqiVQTSgl3jCNRW9WdoxZU-"
	    "ptD6_NGSVNLwAJsUB2r4mm4PctaMuHINKjp_TnuD-5vfi9Tj88hbqvX_"
	    "0j8T62ZaLRdERb1KGDM_"
	    "8bnqQpnLZ0MZQnpLQ8cKIcjj7p0II6pzvqgdO1RqfYx7qG0cbcIRh26rnB9X4rp5Br"
	    "bvDzKe6NOqacZUcNUmbPzI01-hiT0HgJvV592CBOxt2T31ltQ4wCEdzhQeT3n9_"
	    "wQ\""
	    "}";

	ctx = oauth2_http_call_ctx_init(_log);
	params = oauth2_nv_list_init(_log);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "private_key_jwt", params,
					  NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "client_id", "myclient");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "private_key_jwt", params,
					  NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "jwk", s_jwk);
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "private_key_jwt", params,
					  NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	ck_assert_ptr_ne(auth, NULL);
	oauth2_nv_list_add(_log, params, "aud", "myaud");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "private_key_jwt", params,
					  NULL);
	ck_assert_ptr_eq(rv, NULL);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_PRIVATE_KEY_JWT,
			 oauth2_cfg_endpoint_auth_type(auth));

	post = oauth2_nv_list_init(_log);
	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, post);
	ck_assert_int_eq(rc, true);
	str = oauth2_nv_list_get(_log, post, "client_assertion_type");
	ck_assert_ptr_ne(str, NULL);
	ck_assert_str_eq(
	    str, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
	str = oauth2_nv_list_get(_log, post, "client_assertion");
	ck_assert_ptr_ne(str, NULL);
	ck_assert(strncmp(str, "eyJhbGciOi", strlen("eyJhbGciOi")) == 0);
	oauth2_nv_list_free(_log, post);

	test_oauth_auth_clone(auth);

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

START_TEST(test_oauth2_auth_client_cert)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	char *rv = NULL;

	// TODO: make the actual call
	ctx = oauth2_http_call_ctx_init(_log);
	params = oauth2_nv_list_init(_log);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_cert", params,
					  NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "cert", "mycert.pem");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_cert", params,
					  NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);
	oauth2_cfg_endpoint_auth_free(_log, auth);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "key", "mykey.pem");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "client_cert", params,
					  NULL);
	ck_assert_ptr_eq(rv, NULL);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_CLIENT_CERT,
			 oauth2_cfg_endpoint_auth_type(auth));
	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, NULL);
	ck_assert_int_eq(rc, true);

	test_oauth_auth_clone(auth);

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

START_TEST(test_oauth2_auth_http_basic)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	char *rv = NULL;

	// TODO: make the actual call
	ctx = oauth2_http_call_ctx_init(_log);
	params = oauth2_nv_list_init(_log);

	auth = oauth2_cfg_endpoint_auth_init(_log);
	oauth2_nv_list_add(_log, params, "username", "myuser");
	oauth2_nv_list_add(_log, params, "password", "mysecret");
	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "basic", params, NULL);
	ck_assert_ptr_eq(rv, NULL);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_BASIC,
			 oauth2_cfg_endpoint_auth_type(auth));
	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, NULL);
	ck_assert_int_eq(rc, true);

	test_oauth_auth_clone(auth);

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

START_TEST(test_oauth2_auth_none)
{
	bool rc = false;
	oauth2_http_call_ctx_t *ctx = NULL;
	oauth2_cfg_endpoint_auth_t *auth = NULL;
	oauth2_nv_list_t *params = NULL;
	char *rv = NULL;

	rv = oauth2_cfg_set_endpoint_auth(_log, NULL, "none", NULL, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);

	ctx = oauth2_http_call_ctx_init(_log);
	auth = oauth2_cfg_endpoint_auth_init(_log);
	ck_assert_ptr_ne(auth, NULL);

	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "bogus", NULL, NULL);
	ck_assert_ptr_ne(rv, NULL);
	oauth2_mem_free(rv);

	rv = oauth2_cfg_set_endpoint_auth(_log, auth, "none", NULL, NULL);
	ck_assert_ptr_eq(rv, NULL);
	ck_assert_int_eq(OAUTH2_ENDPOINT_AUTH_NONE,
			 oauth2_cfg_endpoint_auth_type(auth));

	rc = oauth2_http_ctx_auth_add(_log, ctx, auth, NULL);
	ck_assert_int_eq(rc, true);

	test_oauth_auth_clone(auth);

	oauth2_cfg_endpoint_auth_free(_log, auth);
	oauth2_nv_list_free(_log, params);
	oauth2_http_call_ctx_free(_log, ctx);
}
END_TEST

static char *get_jwks_uri_json =
    "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"n\":"
    "\"hKvkosOyK33gznaRCNgakMLE2GHS5_7K34oqZRsAWC-7aC420eJNL2z_"
    "8Z7ouWXpJNZ2YHQcqxPe4UZGtiDiFYLdDbQPrCDiTpuRYybe1UmZJ3Kk5fBx9yXKU0zbdSKYPE"
    "eq1w5Fi7rt46YkZ6qwv3Yixo7eTxbglezJOx_YcS5sfXxcwBU1nYbGU_"
    "MgrBXAfy1Hea5tcUSPot-BTMcuj_doHLT_sEm4AZwaZiLhMiqfI-"
    "J6Gv5Hg6aBTXpYv50DEdcoZzkabMHxjHICS9w2FGWAzMt_"
    "AvW4ISlbAxlBroXhTEXC6GIJwoDTskuPlCO4CVa3axh0s1D49JFJoBYasw\",\"e\":"
    "\"AQAB\",\"x5c\":["
    "\"MIIDSjCCAjKgAwIBAgIGAVvvqweOMA0GCSqGSIb3DQEBCwUAMGYxCzAJBgNVBAYTAlVTMQsw"
    "CQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMQ0wCwYDVQQKEwRQaW5nMQwwCgYDVQQLEwNEZX"
    "YxHDAaBgNVBAMTE0NvbmZpZyBTaWduaW5nIENlcnQwHhcNMTcwNTEwMDAwMzM0WhcNMzIwNTA2"
    "MDAwMzM0WjBmMQswCQYDVQQGEwJVUzELMAkGA1UECBMCQ08xDzANBgNVBAcTBkRlbnZlcjENMA"
    "sGA1UEChMEUGluZzEMMAoGA1UECxMDRGV2MRwwGgYDVQQDExNDb25maWcgU2lnbmluZyBDZXJ0"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAhKvkosOyK33gznaRCNgakMLE2GHS5/"
    "7K34oqZRsAWC+7aC420eJNL2z/"
    "8Z7ouWXpJNZ2YHQcqxPe4UZGtiDiFYLdDbQPrCDiTpuRYybe1UmZJ3Kk5fBx9yXKU0zbdSKYPE"
    "eq1w5Fi7rt46YkZ6qwv3Yixo7eTxbglezJOx/YcS5sfXxcwBU1nYbGU/"
    "MgrBXAfy1Hea5tcUSPot+BTMcuj/doHLT/"
    "sEm4AZwaZiLhMiqfI+J6Gv5Hg6aBTXpYv50DEdcoZzkabMHxjHICS9w2FGWAzMt/"
    "AvW4ISlbAxlBroXhTEXC6GIJwoDTskuPlCO4CVa3axh0s1D49JFJoBYaswIDAQABMA0GCSqGSI"
    "b3DQEBCwUAA4IBAQBCYXguSAbrwHw9g+UXuWzgj6b3jN+"
    "OAAQUuvpnY0KrNBentCgC3ualfgieB2c0cyLXBFTNDzMCVb2eB+f66/"
    "ZRQC8W6DTc5aCE3nTH8tSzbMLwwlMnQelkQMF4LZ9NZmrubVT2IYZ+"
    "hzwHhvVOHSQ6kqjQHXWcZ30VEbe6EV47LC1M78v+UX3CP+"
    "lOcovbyHl9J4VqQLKlxajr0QAqHnETkr84fI54RE2kSkWVuWp36VNY39Sl0/"
    "yEmnouFbV0UBMZck7gMNseCtwSYdkwls/LDFEp9D4rF1gHRlSBRskNc/"
    "NaasTSX4JpNf+xakm7yePtuWyAY/"
    "fQ7ETSPMJdVEaL\"],\"x5t\":\"31YdH_bv2Hlg89wmwBphxJZaK64\"}]}";

static char *get_eckey_pem =
    "-----BEGIN PUBLIC "
    "KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXJ+33eo/"
    "U6z4PGV0++"
    "Qdj1Ev2363\n47i7PxTx8Tr87RYHXIIXLRmH1aIz0OVLt4eM9iXDlDGB6ldBFsM8P61nqQ=="
    "\n-----END PUBLIC KEY-----";

const char *valid_access_token = "my_valid_token";

/* build an oauth2 metadata document whose jwks_uri / introspection_endpoint
 * point back at the given (test server) base URL; caller frees */
static char *build_metadata_json(const char *base_url)
{
	char *jwks_uri = oauth2_stradd(NULL, base_url, "/jwks_uri", NULL);
	char *introspection_endpoint =
	    oauth2_stradd(NULL, base_url, "/introspection", NULL);
	char *rv = oauth2_stradd(
	    NULL, "{\"issuer\": \"https://example.com\",\"jwks_uri\": \"",
	    jwks_uri, "\",");
	rv = oauth2_stradd(rv, "\"introspection_endpoint\": \"",
			   introspection_endpoint, "\"}");
	oauth2_mem_free(jwks_uri);
	oauth2_mem_free(introspection_endpoint);
	return rv;
}

START_TEST(test_oauth2_verify_jwk)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0."
	    "eyJzY29wZSI6W10sImNsaWVudF9pZF9uYW1lIjoicm9fY2xpZW50IiwiYWdpZCI6Im"
	    "4zak1UazdXSDVVSU9FTWNEZEZPSVR5eFZ2VW1XRHVyIiwiT3JnTmFtZSI6IlBpbmcg"
	    "SWRlbnRpdHkgQ29ycG9yYXRpb24iLCJjbmYiOnsieDV0I1MyNTYiOiJsNnU5S1VDZ0"
	    "I2UHpHdklpTS0tWEYwTHF3N1ZYejdvQWtoUkhhbEZqOGkwIn0sIlVzZXJuYW1lIjoi"
	    "am9lIiwiZXhwIjoxNTQyMTI5NzgzfQ.MUghlaVxy5ij3HODBl6spAA-h6W7D-"
	    "PoKyhDfR5DnODQqwb5zaqba2pWyJ0d6-4AQfQ6dIe0jfwQeUrPTu2DZLtk3H-"
	    "noCSjtXrFV_RFNfz9kqdEXwkVZAX8H_ySrYFcAx3Ac9C8bZzjRUM6c4emql-"
	    "I6T1fVGqO_"
	    "bVUsWbPmPtNanq3UyqTrlDwQ6weO0ZbLH9tcDpZD4ojNCJjkHa3lvjwYzPNwlAI6a_"
	    "DGng-7rgrobhOiaAgBAwLhq9fvTtM2MWNmWXmUCymq3nGqG_d_t5i_"
	    "x7Zf28T3ejzEX-ETefpTENX7BJ57-vQbAeECRTIo_LhzKTaDkiZWpf6JgraQg";
	char *jwk = "{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"n\":"
		    "\"hKvkosOyK33gznaRCNgakMLE2GHS5_7K34oqZRsAWC-7aC420eJNL2z_"
		    "8Z7ouWXpJNZ2YHQcqxPe4UZGtiDiFYLdDbQPrCDiTpuRYybe1UmZJ3Kk5f"
		    "Bx9yXKU0zbdSKYPE"
		    "eq1w5Fi7rt46YkZ6qwv3Yixo7eTxbglezJOx_YcS5sfXxcwBU1nYbGU_"
		    "MgrBXAfy1Hea5tcUSPot-BTMcuj_doHLT_sEm4AZwaZiLhMiqfI-"
		    "J6Gv5Hg6aBTXpYv50DEdcoZzkabMHxjHICS9w2FGWAzMt_"
		    "AvW4ISlbAxlBroXhTEXC6GIJwoDTskuPlCO4CVa3axh0s1D49JFJoBYasw"
		    "\",\"e\":"
		    "\"AQAB\"}";
	json_t *json_payload = NULL;
	const char *rv = NULL;
	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "jwk", jwk,
						 "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_jwk_dpop)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwicGkuYXRtIjoiMSJ9."
	    "eyJzY29wZSI6WyJvcGVuaWQiXSwiYXV0aG9yaXphdGlvbl9kZXRhaWxzIjpbXSwiY2"
	    "xpZW50X2lkX25hbWUiOiJyb19jbGllbnQiLCJVc2VybmFtZSI6ImpvZSIsIk9yZ05h"
	    "bWUiOiJQaW5nIElkZW50aXR5IENvcnBvcmF0aW9uIiwiY25mIjp7ImprdCI6InZBcG"
	    "RWSVBLenNwMXpzSzVjQ25JTmRLOEdKU0Z3VlNSeV9IZ1VFNDBYUGsifSwiZXhwIjox"
	    "Njk5NDUyNDYzfQ.DihED2HcrAkW9ItLYIAqeweOEyI_"
	    "qqcCfMVmHNEnIpvz7GeaYFQ6E3edj1AWU09NsUa3W3mV5Ze6-"
	    "zgeSwXQf9yEs2TVO88Ye6zpv3F1SPlO8Zhue4qGZJpdKtyz_sPCGRd2v_"
	    "1N6ji9m1IyNzJwiMD32molHWpcIRytke2hG9AZvxzcmJ1lwd0ReVyV8payUmxtVcwN"
	    "yKzTmX-XNV7kNP6DZsnJTOYFgJ98punDpdorpIMFwjOTcFk8zMFdHO9rdR_"
	    "jUI4NGXlfmLXtTrS-FdSd3bRDQFuJA5qGdNie-5vS-kfeIUCaAQZFXR6MsD-Dz_"
	    "xKPhuDQecbDiIj5s726Q";
	char *jwk =
	    "{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"n\":"
	    "\"hKvkosOyK33gznaRCNgakMLE2GHS5_7K34oqZRsAWC-7aC420eJNL2z_"
	    "8Z7ouWXpJNZ2YHQcqxPe4UZGtiDiFYLdDbQPrCDiTpuRYybe1UmZJ3Kk5fBx9yXKU0"
	    "zbdSKYPEeq1w5Fi7rt46YkZ6qwv3Yixo7eTxbglezJOx_YcS5sfXxcwBU1nYbGU_"
	    "MgrBXAfy1Hea5tcUSPot-BTMcuj_doHLT_sEm4AZwaZiLhMiqfI-"
	    "J6Gv5Hg6aBTXpYv50DEdcoZzkabMHxjHICS9w2FGWAzMt_"
	    "AvW4ISlbAxlBroXhTEXC6GIJwoDTskuPlCO4CVa3axh0s1D49JFJoBYasw\","
	    "\"e\":\"AQAB\"}";
	char *dpop =
	    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlJTMjU2IiwiandrIjp7Imt0eSI6IlJTQS"
	    "IsImUiOiJBUUFCIiwibiI6InJiOXZ5ekFJaVFqQUVFdGFTZnJnU2NSVHotVnNEZ2hp"
	    "b1Z2ajNJNnlZbHJ2TFdaNHFWdEtzUDNQU3Z4dTNVejdWTWRwVFEyODc5WlRGVWh0LV"
	    "9Cc3M1NHNtOUdJTTZQVGRZY3VDN3dOMHR2N2JHMDNsVGdOUFdvcmZrMzRhSVk1NHh1"
	    "Tmo5SHNBVnJKRG1NWklWTnBOUGZabXcwcDVheFBVQ19OTEw4YVhUeDJnWFZFV3V4dG"
	    "NXSjFzbzFHVE5pbXZPMXM1eklTaDZvTXlDVFRhQ1N2el9DYWVwektTeXZfc00yWk9Y"
	    "VkhUVzZ2SEM4Q0tMY2VwT1NFLWx0UXV3TUF6MWxEU0szQ0hURFRTMVNzdEpVMklKam"
	    "hobnFwVVgzVHNxQ0E5em9PQlk4aXVRd3hCTDBicFl4T0dVZ21oNXU0Sm90bFlzZkU0"
	    "T3FMdG1ueGJuSzdydyJ9fQ."
	    "eyJqdGkiOiIrSmJDS3hrazFUNXQ4bys1IiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cH"
	    "M6Ly9sb2NhbGhvc3Quem1hcnR6b25lLmV1L2FwaS8iLCJpYXQiOjE2OTk0NDUyNjMs"
	    "ImF0aCI6Ikd6TkR1S1poVHd5dHppN09rd3VXMjhwQ0xTb0paZ2xmN1pNRG94SGQ2dk"
	    "kifQ.K-"
	    "xn9siYFnhi3y5gejKwwIEzD2uKmmtfqV0XDbHh7JZ2RNQJfBNpyiEhSUT5dXc5AY8h"
	    "RzUyWmi4cmE0yW97FKphZdbeumFBGuLiTyMQNVTUWdjMOS7-uWV27bZXj-KaI3C9c_"
	    "mNHjsuW_Ax5LSK35u8Iw_A25EXrJhezzAP74chiKJN1pw3eq_2EZlUF-"
	    "ihz7Y045sW56EBf-4SCJUfOhGnrb7rHg3KXMiOcSdEnzFiaTSYOozlMZxFvY-"
	    "VnaqksBZ17-mGMSi7K_"
	    "9QdBac7ick7OQ7VecYittd5nmnvrRaGytJdJYOSfB5HDPtoaXFNGj24yaJan3IOr2H"
	    "bg2t8A";
	json_t *json_payload = NULL;
	oauth2_http_request_t *request = NULL;
	const char *rv = NULL;
	/*
	oauth2_nv_list_t *params = NULL;
	oauth2_cache_t *cache = NULL;

	rc = oauth2_parse_form_encoded_params(
	    _log, "name=dpop-cache&max_entries=5", &params);
	ck_assert_int_eq(rc, true);

	cache = oauth2_cache_init(_log, "shm", params);
	rc = oauth2_cache_post_config(_log, cache);
	ck_assert_int_eq(rc, true);
	*/
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "jwk", jwk,
	    "verify.exp=skip&type=dpop&dpop.iat.verify=skip"); // &dpop.cache=dpop-cache
	ck_assert_ptr_eq(rv, NULL);

	request = oauth2_http_request_init(_log);
	oauth2_http_request_scheme_set(_log, request, "https");
	oauth2_http_request_hostname_set(_log, request,
					 "localhost.zmartzone.eu");
	// oauth2_http_request_port_set();
	oauth2_http_request_path_set(_log, request, "/api/");
	oauth2_http_request_method_set(_log, request, OAUTH2_HTTP_METHOD_GET);

	oauth2_http_request_header_set(_log, request, "DPoP", dpop);

	rc = oauth2_token_verify(_log, request, verify, jwt, &json_payload,
				 NULL);
	ck_assert_int_eq(rc, true);

	// now it should be in the cache
	json_decref(json_payload);
	rc = oauth2_token_verify(_log, request, verify, jwt, &json_payload,
				 NULL);
	ck_assert_int_eq(rc, false);

	oauth2_http_request_free(_log, request);
	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
	/*
	oauth2_nv_list_free(_log, params);
	*/
}
END_TEST

START_TEST(test_oauth2_verify_jwk_dpop_chained)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwicGkuYXRtIjoiMSJ9."
	    "eyJzY29wZSI6WyJvcGVuaWQiXSwiYXV0aG9yaXphdGlvbl9kZXRhaWxzIjpbXSwiY2"
	    "xpZW50X2lkX25hbWUiOiJyb19jbGllbnQiLCJVc2VybmFtZSI6ImpvZSIsIk9yZ05h"
	    "bWUiOiJQaW5nIElkZW50aXR5IENvcnBvcmF0aW9uIiwiY25mIjp7ImprdCI6InZBcG"
	    "RWSVBLenNwMXpzSzVjQ25JTmRLOEdKU0Z3VlNSeV9IZ1VFNDBYUGsifSwiZXhwIjox"
	    "Njk5NDUyNDYzfQ.DihED2HcrAkW9ItLYIAqeweOEyI_"
	    "qqcCfMVmHNEnIpvz7GeaYFQ6E3edj1AWU09NsUa3W3mV5Ze6-"
	    "zgeSwXQf9yEs2TVO88Ye6zpv3F1SPlO8Zhue4qGZJpdKtyz_sPCGRd2v_"
	    "1N6ji9m1IyNzJwiMD32molHWpcIRytke2hG9AZvxzcmJ1lwd0ReVyV8payUmxtVcwN"
	    "yKzTmX-XNV7kNP6DZsnJTOYFgJ98punDpdorpIMFwjOTcFk8zMFdHO9rdR_"
	    "jUI4NGXlfmLXtTrS-FdSd3bRDQFuJA5qGdNie-5vS-kfeIUCaAQZFXR6MsD-Dz_"
	    "xKPhuDQecbDiIj5s726Q";
	char *jwk =
	    "{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"n\":"
	    "\"hKvkosOyK33gznaRCNgakMLE2GHS5_7K34oqZRsAWC-7aC420eJNL2z_"
	    "8Z7ouWXpJNZ2YHQcqxPe4UZGtiDiFYLdDbQPrCDiTpuRYybe1UmZJ3Kk5fBx9yXKU0"
	    "zbdSKYPEeq1w5Fi7rt46YkZ6qwv3Yixo7eTxbglezJOx_YcS5sfXxcwBU1nYbGU_"
	    "MgrBXAfy1Hea5tcUSPot-BTMcuj_doHLT_sEm4AZwaZiLhMiqfI-"
	    "J6Gv5Hg6aBTXpYv50DEdcoZzkabMHxjHICS9w2FGWAzMt_"
	    "AvW4ISlbAxlBroXhTEXC6GIJwoDTskuPlCO4CVa3axh0s1D49JFJoBYasw\","
	    "\"e\":\"AQAB\"}";
	char *dpop =
	    "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IlJTMjU2IiwiandrIjp7Imt0eSI6IlJTQS"
	    "IsImUiOiJBUUFCIiwibiI6InJiOXZ5ekFJaVFqQUVFdGFTZnJnU2NSVHotVnNEZ2hp"
	    "b1Z2ajNJNnlZbHJ2TFdaNHFWdEtzUDNQU3Z4dTNVejdWTWRwVFEyODc5WlRGVWh0LV"
	    "9Cc3M1NHNtOUdJTTZQVGRZY3VDN3dOMHR2N2JHMDNsVGdOUFdvcmZrMzRhSVk1NHh1"
	    "Tmo5SHNBVnJKRG1NWklWTnBOUGZabXcwcDVheFBVQ19OTEw4YVhUeDJnWFZFV3V4dG"
	    "NXSjFzbzFHVE5pbXZPMXM1eklTaDZvTXlDVFRhQ1N2el9DYWVwektTeXZfc00yWk9Y"
	    "VkhUVzZ2SEM4Q0tMY2VwT1NFLWx0UXV3TUF6MWxEU0szQ0hURFRTMVNzdEpVMklKam"
	    "hobnFwVVgzVHNxQ0E5em9PQlk4aXVRd3hCTDBicFl4T0dVZ21oNXU0Sm90bFlzZkU0"
	    "T3FMdG1ueGJuSzdydyJ9fQ."
	    "eyJqdGkiOiIrSmJDS3hrazFUNXQ4bys1IiwiaHRtIjoiR0VUIiwiaHR1IjoiaHR0cH"
	    "M6Ly9sb2NhbGhvc3Quem1hcnR6b25lLmV1L2FwaS8iLCJpYXQiOjE2OTk0NDUyNjMs"
	    "ImF0aCI6Ikd6TkR1S1poVHd5dHppN09rd3VXMjhwQ0xTb0paZ2xmN1pNRG94SGQ2dk"
	    "kifQ.K-"
	    "xn9siYFnhi3y5gejKwwIEzD2uKmmtfqV0XDbHh7JZ2RNQJfBNpyiEhSUT5dXc5AY8h"
	    "RzUyWmi4cmE0yW97FKphZdbeumFBGuLiTyMQNVTUWdjMOS7-uWV27bZXj-KaI3C9c_"
	    "mNHjsuW_Ax5LSK35u8Iw_A25EXrJhezzAP74chiKJN1pw3eq_2EZlUF-"
	    "ihz7Y045sW56EBf-4SCJUfOhGnrb7rHg3KXMiOcSdEnzFiaTSYOozlMZxFvY-"
	    "VnaqksBZ17-mGMSi7K_"
	    "9QdBac7ick7OQ7VecYittd5nmnvrRaGytJdJYOSfB5HDPtoaXFNGj24yaJan3IOr2H"
	    "bg2t8A";
	json_t *json_payload = NULL;
	oauth2_http_request_t *request = NULL;
	const char *rv = NULL;

	// a first verifier that will not verify the RS256-signed token
	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "plain",
						 "mysecret", "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	// a second verifier that does verify the token and requires a fresh
	// DPoP proof
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "jwk", jwk,
	    "verify.exp=skip&type=dpop&dpop.iat.verify=required");
	ck_assert_ptr_eq(rv, NULL);

	request = oauth2_http_request_init(_log);
	oauth2_http_request_scheme_set(_log, request, "https");
	oauth2_http_request_hostname_set(_log, request,
					 "localhost.zmartzone.eu");
	oauth2_http_request_path_set(_log, request, "/api/");
	oauth2_http_request_method_set(_log, request, OAUTH2_HTTP_METHOD_GET);

	oauth2_http_request_header_set(_log, request, "DPoP", dpop);

	// the stale proof must be rejected against the succeeding (second)
	// verifier's dpop.iat.verify=required; the first (bearer) verifier's
	// unset DPoP configuration would skip the iat and replay checks
	rc = oauth2_token_verify(_log, request, verify, jwt, &json_payload,
				 NULL);
	ck_assert_int_eq(rc, false);

	oauth2_http_request_free(_log, request);
	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

// build a DPoP proof signed with "jwk", embedding "jwk_hdr_json" (which may be
// the public-only or the private serialization of the key) in the "jwk" header
static char *_dpop_proof_create(cjose_jwk_t *jwk, const char *jwk_hdr_json,
				const char *jti, const char *ath)
{
	char *rv = NULL, *payload = NULL;
	cjose_header_t *hdr = NULL;
	cjose_jws_t *jws = NULL;
	json_t *p = NULL;
	const char *proof = NULL;
	cjose_err err;

	hdr = cjose_header_new(&err);
	if (hdr == NULL)
		goto end;
	if (cjose_header_set(hdr, CJOSE_HDR_ALG, "ES256", &err) == false)
		goto end;
	if (cjose_header_set(hdr, "typ", "dpop+jwt", &err) == false)
		goto end;
	if (cjose_header_set_raw(hdr, "jwk", jwk_hdr_json, &err) == false)
		goto end;

	p = json_object();
	json_object_set_new(p, "jti", json_string(jti));
	json_object_set_new(p, "htm", json_string("GET"));
	json_object_set_new(p, "htu",
			    json_string("https://localhost.zmartzone.eu/api/"));
	json_object_set_new(p, "iat", json_integer(oauth2_time_now_sec()));
	json_object_set_new(p, "ath", json_string(ath));
	payload = json_dumps(p, JSON_COMPACT);

	jws = cjose_jws_sign(jwk, hdr, (const uint8_t *)payload,
			     strlen(payload), &err);
	if (jws == NULL)
		goto end;
	if (cjose_jws_export(jws, &proof, &err) == false)
		goto end;

	rv = oauth2_strdup(proof);

end:

	if (payload)
		free(payload);
	if (p)
		json_decref(p);
	if (hdr)
		cjose_header_release(hdr);
	if (jws)
		cjose_jws_release(jws);

	return rv;
}

// regression test for the RFC 9449 section 4.3 step 7 check: a DPoP proof whose
// "jwk" header carries private key material must be rejected; the proof is
// otherwise valid (a positive control with the public-only key is accepted
// first) so the rejection is solely due to the embedded private key
START_TEST(test_oauth2_verify_dpop_private_key_rejected)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	const char *rv = NULL;
	cjose_jwk_t *jwk = NULL;
	cjose_err err;
	char *jwk_pub = NULL, *jwk_priv = NULL;
	unsigned char *thumb = NULL, *ath_bytes = NULL;
	unsigned int thumb_len = 0, ath_len = 0;
	char *jkt = NULL, *ath = NULL, *access_token = NULL;
	char *proof_pub = NULL, *proof_priv = NULL;
	json_t *at_payload = NULL, *cnf = NULL, *json_payload = NULL;
	oauth2_http_request_t *request = NULL;

	// throwaway P-256 key pair (RFC 7515 appendix A.3) including private
	// "d"
	const char *ec_key =
	    "{\"kty\":\"EC\",\"crv\":\"P-256\","
	    "\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\","
	    "\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\","
	    "\"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"}";

	jwk = cjose_jwk_import(ec_key, strlen(ec_key), &err);
	ck_assert_ptr_ne(jwk, NULL);

	// public-only and private serializations to embed in the proof header
	jwk_pub = cjose_jwk_to_json(jwk, false, &err);
	ck_assert_ptr_ne(jwk_pub, NULL);
	jwk_priv = cjose_jwk_to_json(jwk, true, &err);
	ck_assert_ptr_ne(jwk_priv, NULL);

	// cnf.jkt = base64url(SHA-256(public JWK)) binds the access token
	rc = oauth2_jose_jwk_thumbprint(_log, jwk, &thumb, &thumb_len);
	ck_assert_int_eq(rc, true);
	oauth2_base64url_encode(_log, thumb, thumb_len, &jkt);
	ck_assert_ptr_ne(jkt, NULL);

	// mint a DPoP-bound access token signed with the EC key
	at_payload = json_object();
	cnf = json_object();
	json_object_set_new(cnf, "jkt", json_string(jkt));
	json_object_set_new(at_payload, "cnf", cnf);
	access_token = oauth2_jwt_create(_log, jwk, "ES256", NULL, NULL, NULL,
					 NULL, 0, false, false, at_payload);
	ck_assert_ptr_ne(access_token, NULL);

	// ath = base64url(SHA-256(access token))
	rc = oauth2_jose_hash_bytes(_log, "sha256",
				    (const unsigned char *)access_token,
				    strlen(access_token), &ath_bytes, &ath_len);
	ck_assert_int_eq(rc, true);
	oauth2_base64url_encode(_log, ath_bytes, ath_len, &ath);
	ck_assert_ptr_ne(ath, NULL);

	// two otherwise-identical proofs differing only by the private "d"
	proof_pub = _dpop_proof_create(jwk, jwk_pub, "jti-dpop-pub", ath);
	ck_assert_ptr_ne(proof_pub, NULL);
	proof_priv = _dpop_proof_create(jwk, jwk_priv, "jti-dpop-priv", ath);
	ck_assert_ptr_ne(proof_priv, NULL);

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "jwk", jwk_pub,
	    "verify.exp=skip&type=dpop&dpop.iat.verify=skip");
	ck_assert_ptr_eq(rv, NULL);

	request = oauth2_http_request_init(_log);
	oauth2_http_request_scheme_set(_log, request, "https");
	oauth2_http_request_hostname_set(_log, request,
					 "localhost.zmartzone.eu");
	oauth2_http_request_path_set(_log, request, "/api/");
	oauth2_http_request_method_set(_log, request, OAUTH2_HTTP_METHOD_GET);

	// positive control: the public-key proof is accepted, proving the proof
	// is otherwise valid
	oauth2_http_request_header_set(_log, request, "DPoP", proof_pub);
	rc = oauth2_token_verify(_log, request, verify, access_token,
				 &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	if (json_payload) {
		json_decref(json_payload);
		json_payload = NULL;
	}

	// regression: the same proof carrying the private key must be rejected
	oauth2_http_request_header_set(_log, request, "DPoP", proof_priv);
	rc = oauth2_token_verify(_log, request, verify, access_token,
				 &json_payload, NULL);
	ck_assert_int_eq(rc, false);
	if (json_payload)
		json_decref(json_payload);

	oauth2_http_request_free(_log, request);
	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(at_payload);
	oauth2_mem_free(jkt);
	oauth2_mem_free(ath);
	oauth2_mem_free(thumb);
	oauth2_mem_free(ath_bytes);
	oauth2_mem_free(access_token);
	oauth2_mem_free(proof_pub);
	oauth2_mem_free(proof_priv);
	cjose_get_dealloc()(jwk_pub);
	cjose_get_dealloc()(jwk_priv);
	cjose_jwk_release(jwk);
}
END_TEST

// build a DPoP claims payload; any NULL/0 field is omitted so callers can drop
// a single required claim to exercise its validation-failure branch
static json_t *_dpop_claims(const char *jti, const char *htm, const char *htu,
			    oauth2_time_t iat, const char *ath)
{
	json_t *p = json_object();
	if (jti != NULL)
		json_object_set_new(p, "jti", json_string(jti));
	if (htm != NULL)
		json_object_set_new(p, "htm", json_string(htm));
	if (htu != NULL)
		json_object_set_new(p, "htu", json_string(htu));
	if (iat != 0)
		json_object_set_new(p, "iat", json_integer(iat));
	if (ath != NULL)
		json_object_set_new(p, "ath", json_string(ath));
	return p;
}

// sign a DPoP proof; "typ" and "jwk" header fields are only set when non-NULL,
// so a caller can omit them to drive the corresponding error path
static char *_dpop_proof_build(cjose_jwk_t *sign_jwk, const char *alg,
			       const char *typ, const char *jwk_hdr_json,
			       json_t *payload)
{
	char *rv = NULL, *payload_str = NULL;
	cjose_header_t *hdr = NULL;
	cjose_jws_t *jws = NULL;
	const char *proof = NULL;
	cjose_err err;

	hdr = cjose_header_new(&err);
	if (hdr == NULL)
		goto end;
	if (cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err) == false)
		goto end;
	if ((typ != NULL) && (cjose_header_set(hdr, "typ", typ, &err) == false))
		goto end;
	if ((jwk_hdr_json != NULL) &&
	    (cjose_header_set_raw(hdr, "jwk", jwk_hdr_json, &err) == false))
		goto end;

	payload_str = json_dumps(payload, JSON_COMPACT);
	jws = cjose_jws_sign(sign_jwk, hdr, (const uint8_t *)payload_str,
			     strlen(payload_str), &err);
	if (jws == NULL)
		goto end;
	if (cjose_jws_export(jws, &proof, &err) == false)
		goto end;
	rv = oauth2_strdup(proof);

end:
	if (payload_str)
		free(payload_str);
	if (hdr)
		cjose_header_release(hdr);
	if (jws)
		cjose_jws_release(jws);
	return rv;
}

// run a single DPoP verification against a freshly-built GET request to
// https://localhost.zmartzone.eu/api/ (a NULL proof omits the DPoP header)
static bool _dpop_verify_proof(oauth2_cfg_dpop_verify_t *dpop,
			       const char *proof, const char *access_token,
			       json_t *at_payload)
{
	bool rc = false;
	oauth2_http_request_t *r = oauth2_http_request_init(_log);
	oauth2_http_request_scheme_set(_log, r, "https");
	oauth2_http_request_hostname_set(_log, r, "localhost.zmartzone.eu");
	oauth2_http_request_path_set(_log, r, "/api/");
	oauth2_http_request_method_set(_log, r, OAUTH2_HTTP_METHOD_GET);
	if (proof != NULL)
		oauth2_http_request_header_set(_log, r, "DPoP", proof);
	rc = oauth2_dpop_token_verify(_log, dpop, r, access_token, at_payload);
	oauth2_http_request_free(_log, r);
	return rc;
}

START_TEST(test_oauth2_dpop_branches)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	oauth2_cfg_dpop_verify_t *dpop = NULL;
	const char *rv = NULL;
	cjose_jwk_t *jwk = NULL;
	cjose_err err;
	char *jwk_pub = NULL, *access_token = NULL, *jkt = NULL, *ath = NULL;
	char *proof = NULL;
	unsigned char *thumb = NULL, *ath_bytes = NULL;
	unsigned int thumb_len = 0, ath_len = 0;
	json_t *at_payload = NULL, *cnf = NULL, *claims = NULL;
	oauth2_http_request_t *r = NULL;
	const char *HTU = "https://localhost.zmartzone.eu/api/";
	oauth2_time_t iat = oauth2_time_now_sec();

	const char *ec_key =
	    "{\"kty\":\"EC\",\"crv\":\"P-256\","
	    "\"x\":\"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU\","
	    "\"y\":\"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0\","
	    "\"d\":\"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI\"}";

	jwk = cjose_jwk_import(ec_key, strlen(ec_key), &err);
	ck_assert_ptr_ne(jwk, NULL);
	jwk_pub = cjose_jwk_to_json(jwk, false, &err);
	ck_assert_ptr_ne(jwk_pub, NULL);

	rc = oauth2_jose_jwk_thumbprint(_log, jwk, &thumb, &thumb_len);
	ck_assert_int_eq(rc, true);
	oauth2_base64url_encode(_log, thumb, thumb_len, &jkt);

	at_payload = json_object();
	cnf = json_object();
	json_object_set_new(cnf, "jkt", json_string(jkt));
	json_object_set_new(at_payload, "cnf", cnf);
	access_token = oauth2_jwt_create(_log, jwk, "ES256", NULL, NULL, NULL,
					 NULL, 0, false, false, at_payload);
	ck_assert_ptr_ne(access_token, NULL);

	rc = oauth2_jose_hash_bytes(_log, "sha256",
				    (const unsigned char *)access_token,
				    strlen(access_token), &ath_bytes, &ath_len);
	ck_assert_int_eq(rc, true);
	oauth2_base64url_encode(_log, ath_bytes, ath_len, &ath);

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "jwk", jwk_pub,
	    "verify.exp=skip&type=dpop&dpop.iat.verify=skip");
	ck_assert_ptr_eq(rv, NULL);
	dpop = &verify->dpop;

	// NULL request / NULL json_payload guards
	r = oauth2_http_request_init(_log);
	rc = oauth2_dpop_token_verify(_log, dpop, NULL, access_token,
				      at_payload);
	ck_assert_int_eq(rc, false);
	rc = oauth2_dpop_token_verify(_log, dpop, r, access_token, NULL);
	ck_assert_int_eq(rc, false);
	oauth2_http_request_free(_log, r);

	// no DPoP header on the request
	rc = _dpop_verify_proof(dpop, NULL, access_token, at_payload);
	ck_assert_int_eq(rc, false);

	// malformed proof (not a parseable JWS)
	rc = _dpop_verify_proof(dpop, "not-a-jws", access_token, at_payload);
	ck_assert_int_eq(rc, false);

#define DPOP_REJECT(_typ, _jwkhdr, _claims)                                    \
	do {                                                                   \
		claims = (_claims);                                            \
		proof = _dpop_proof_build(jwk, "ES256", (_typ), (_jwkhdr),     \
					  claims);                             \
		ck_assert_ptr_ne(proof, NULL);                                 \
		rc =                                                           \
		    _dpop_verify_proof(dpop, proof, access_token, at_payload); \
		ck_assert_int_eq(rc, false);                                   \
		oauth2_mem_free(proof);                                        \
		proof = NULL;                                                  \
		json_decref(claims);                                           \
		claims = NULL;                                                 \
	} while (0)

	// missing "typ" header
	DPOP_REJECT(NULL, jwk_pub, _dpop_claims("j1", "GET", HTU, iat, ath));
	// missing "jwk" header
	DPOP_REJECT("dpop+jwt", NULL, _dpop_claims("j2", "GET", HTU, iat, ath));
	// wrong "typ" value
	DPOP_REJECT("JWT", jwk_pub, _dpop_claims("j3", "GET", HTU, iat, ath));
	// each required claim omitted in turn
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j4", "GET", NULL, iat, ath)); // no htu
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j5", NULL, HTU, iat, ath)); // no htm
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims(NULL, "GET", HTU, iat, ath)); // no jti
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j6", "GET", HTU, 0, ath)); // no iat
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j7", "GET", HTU, iat, NULL)); // no ath
	// htm mismatch (proof says POST, request is GET)
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j8", "POST", HTU, iat, ath));
	// htu mismatch
	DPOP_REJECT(
	    "dpop+jwt", jwk_pub,
	    _dpop_claims("j9", "GET", "https://elsewhere.example/x", iat, ath));
	// ath is valid base64url but does not match the access token hash
	DPOP_REJECT(
	    "dpop+jwt", jwk_pub,
	    _dpop_claims("j10", "GET", HTU, iat,
			 "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
	// ath is not valid base64url at all
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j11", "GET", HTU, iat, "!!!not-base64!!!"));

	// the next cases use a fully valid proof, so the failure is in the
	// access-token confirmation (cnf/jkt) handling
	// access token without a cnf claim
	claims = _dpop_claims("j12", "GET", HTU, iat, ath);
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	json_t *at_nocnf = json_object();
	rc = _dpop_verify_proof(dpop, proof, access_token, at_nocnf);
	ck_assert_int_eq(rc, false);
	json_decref(at_nocnf);
	oauth2_mem_free(proof);
	json_decref(claims);

	// cnf.jkt is valid base64url but binds a different key
	claims = _dpop_claims("j13", "GET", HTU, iat, ath);
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	json_t *at_badjkt =
	    json_pack("{s:{s:s}}", "cnf", "jkt",
		      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
	rc = _dpop_verify_proof(dpop, proof, access_token, at_badjkt);
	ck_assert_int_eq(rc, false);
	json_decref(at_badjkt);
	oauth2_mem_free(proof);
	json_decref(claims);

	// cnf.jkt is not valid base64url
	claims = _dpop_claims("j14", "GET", HTU, iat, ath);
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	json_t *at_invjkt =
	    json_pack("{s:{s:s}}", "cnf", "jkt", "!!!not-base64!!!");
	rc = _dpop_verify_proof(dpop, proof, access_token, at_invjkt);
	ck_assert_int_eq(rc, false);
	json_decref(at_invjkt);
	oauth2_mem_free(proof);
	json_decref(claims);

	// positive control: a fully valid proof bound to the access token
	claims = _dpop_claims("j15", "GET", HTU, iat, ath);
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	rc = _dpop_verify_proof(dpop, proof, access_token, at_payload);
	ck_assert_int_eq(rc, true);
	oauth2_mem_free(proof);
	json_decref(claims);

	// invalid JWK JSON in the proof header
	DPOP_REJECT("dpop+jwt", "{\"kty\":\"oops\"}",
		    _dpop_claims("j16", "GET", HTU, iat, ath));

	// a fully valid proof but a NULL access token at confirmation time
	claims = _dpop_claims("j17", "GET", HTU, iat, ath);
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	rc = _dpop_verify_proof(dpop, proof, NULL, at_payload);
	ck_assert_int_eq(rc, false);
	oauth2_mem_free(proof);
	json_decref(claims);

	// a valid proof carrying an optional "nonce" claim still verifies
	claims = _dpop_claims("j18", "GET", HTU, iat, ath);
	json_object_set_new(claims, "nonce", json_string("server-nonce"));
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	rc = _dpop_verify_proof(dpop, proof, access_token, at_payload);
	ck_assert_int_eq(rc, true);
	oauth2_mem_free(proof);
	json_decref(claims);

	// "htu" is compared after RFC 3986 normalization: a differently
	// cased path does not match, a differently cased host does
	DPOP_REJECT("dpop+jwt", jwk_pub,
		    _dpop_claims("j19", "GET",
				 "https://localhost.zmartzone.eu/API/", iat,
				 ath));
	claims = _dpop_claims("j20", "GET",
			      "HTTPS://LOCALHOST.zmartzone.eu/api/", iat, ath);
	proof = _dpop_proof_build(jwk, "ES256", "dpop+jwt", jwk_pub, claims);
	rc = _dpop_verify_proof(dpop, proof, access_token, at_payload);
	ck_assert_int_eq(rc, true);
	oauth2_mem_free(proof);
	json_decref(claims);

#undef DPOP_REJECT

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(at_payload);
	oauth2_mem_free(jkt);
	oauth2_mem_free(ath);
	oauth2_mem_free(thumb);
	oauth2_mem_free(ath_bytes);
	oauth2_mem_free(access_token);
	cjose_get_dealloc()(jwk_pub);
	cjose_jwk_release(jwk);
}
END_TEST

START_TEST(test_oauth2_verify_jwks_uri)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0."
	    "eyJzY29wZSI6W10sImNsaWVudF9pZF9uYW1lIjoicm9fY2xpZW50IiwiYWdpZCI6Im"
	    "4zak1UazdXSDVVSU9FTWNEZEZPSVR5eFZ2VW1XRHVyIiwiT3JnTmFtZSI6IlBpbmcg"
	    "SWRlbnRpdHkgQ29ycG9yYXRpb24iLCJjbmYiOnsieDV0I1MyNTYiOiJsNnU5S1VDZ0"
	    "I2UHpHdklpTS0tWEYwTHF3N1ZYejdvQWtoUkhhbEZqOGkwIn0sIlVzZXJuYW1lIjoi"
	    "am9lIiwiZXhwIjoxNTQyMTI5NzgzfQ.MUghlaVxy5ij3HODBl6spAA-h6W7D-"
	    "PoKyhDfR5DnODQqwb5zaqba2pWyJ0d6-4AQfQ6dIe0jfwQeUrPTu2DZLtk3H-"
	    "noCSjtXrFV_RFNfz9kqdEXwkVZAX8H_ySrYFcAx3Ac9C8bZzjRUM6c4emql-"
	    "I6T1fVGqO_"
	    "bVUsWbPmPtNanq3UyqTrlDwQ6weO0ZbLH9tcDpZD4ojNCJjkHa3lvjwYzPNwlAI6a_"
	    "DGng-7rgrobhOiaAgBAwLhq9fvTtM2MWNmWXmUCymq3nGqG_d_t5i_"
	    "x7Zf28T3ejzEX-ETefpTENX7BJ57-vQbAeECRTIo_LhzKTaDkiZWpf6JgraQg";
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *url = NULL;
	oauth2_check_http_response_t resp = {.status_code = 200,
					     .content_type = "application/json",
					     .body = get_jwks_uri_json};
	oauth2_check_http_server_t *srv = NULL;

	srv = oauth2_check_http_server_start(&resp);
	ck_assert_ptr_ne(srv, NULL);

	url = oauth2_stradd(NULL, oauth2_check_http_server_url(srv),
			    "/jwks_uri", NULL);
	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "jwks_uri", url,
						 "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_check_http_server_stop(srv);
	oauth2_cfg_token_verify_free(_log, verify);
	oauth2_mem_free(url);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_eckey_uri)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJ0eXAiOiJKV1QiLCJraWQiOiIwOWQ0ZmExNy0yMjNlLTQwZmEtYjI4MC04OTRlOD"
	    "QzZDcwMWYiLCJhbGciOiJFUzI1NiIsImlzcyI6Imh0dHBzOi8vYWNjb3VudHMuZ29v"
	    "Z2xlLmNvbSIsImNsaWVudCI6IjY4NjMwMzIzMzEzMS1wZjA4b3J2YzVyY3BmaXQwdm"
	    "xxNW82dWg0N3UyZW5mZy5hcHBzLmdvb2dsZXVzZXJjb250ZW50LmNvbSIsInNpZ25l"
	    "ciI6ImFybjphd3M6ZWxhc3RpY2xvYWRiYWxhbmNpbmc6ZXUtY2VudHJhbC0xOjAwNj"
	    "E3NTk0MDQ5NDpsb2FkYmFsYW5jZXIvYXBwL2JhbGFuY2VyMS8xODE3NThhZTJiMGMz"
	    "ZWRlIiwiZXhwIjoxNTQyMDQ1Mzk5fQ==."
	    "ewogICJzdWIiOiAiMTA5NzE2NDkyNjgxNjg2MTcyOTY5IiwKICAibmFtZSI6ICJIYW"
	    "5zIFphbmRiZWx0IiwKICAiZ2l2ZW5fbmFtZSI6ICJIYW5zIiwKICAiZmFtaWx5X25h"
	    "bWUiOiAiWmFuZGJlbHQiLAogICJwcm9maWxlIjogImh0dHBzOi8vcGx1cy5nb29nbG"
	    "UuY29tLzEwOTcxNjQ5MjY4MTY4NjE3Mjk2OSIsCiAgInBpY3R1cmUiOiAiaHR0cHM6"
	    "Ly9saDMuZ29vZ2xldXNlcmNvbnRlbnQuY29tLy1pOUc3U1V2S1FETS9BQUFBQUFBQU"
	    "FBSS9BQUFBQUFBQUFBQS9zeEFzTk5FVlJWZy9waG90by5qcGciCn0=."
	    "AlH8PGya9avWoGVkWOFWbMNiLdpSDQZqP-"
	    "OuGfIXHw1CZWjxfJInXYiRsKRZlvlXJA5fguaeNKZ1Q_RyDjNqRg==";
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *url = NULL;
	oauth2_check_http_response_t resp = {.status_code = 200,
					     .body = get_eckey_pem};
	oauth2_check_http_server_t *srv = NULL;

	srv = oauth2_check_http_server_start(&resp);
	ck_assert_ptr_ne(srv, NULL);

	url = oauth2_stradd(NULL, oauth2_check_http_server_url(srv), "/ec_key",
			    NULL);
	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "eckey_uri",
						 url, NULL);
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_check_http_server_stop(srv);
	oauth2_cfg_token_verify_free(_log, verify);
	oauth2_mem_free(url);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_aws_alb)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJ0eXAiOiJKV1QiLCJraWQiOiIwOWQ0ZmExNy0yMjNlLTQwZmEtYjI4MC04OTRlOD"
	    "QzZDcwMWYiLCJhbGciOiJFUzI1NiIsImlzcyI6Imh0dHBzOi8vYWNjb3VudHMuZ29v"
	    "Z2xlLmNvbSIsImNsaWVudCI6IjY4NjMwMzIzMzEzMS1wZjA4b3J2YzVyY3BmaXQwdm"
	    "xxNW82dWg0N3UyZW5mZy5hcHBzLmdvb2dsZXVzZXJjb250ZW50LmNvbSIsInNpZ25l"
	    "ciI6ImFybjphd3M6ZWxhc3RpY2xvYWRiYWxhbmNpbmc6ZXUtY2VudHJhbC0xOjAwNj"
	    "E3NTk0MDQ5NDpsb2FkYmFsYW5jZXIvYXBwL2JhbGFuY2VyMS8xODE3NThhZTJiMGMz"
	    "ZWRlIiwiZXhwIjoxNTQyMDQ1Mzk5fQ==."
	    "ewogICJzdWIiOiAiMTA5NzE2NDkyNjgxNjg2MTcyOTY5IiwKICAibmFtZSI6ICJIYW"
	    "5zIFphbmRiZWx0IiwKICAiZ2l2ZW5fbmFtZSI6ICJIYW5zIiwKICAiZmFtaWx5X25h"
	    "bWUiOiAiWmFuZGJlbHQiLAogICJwcm9maWxlIjogImh0dHBzOi8vcGx1cy5nb29nbG"
	    "UuY29tLzEwOTcxNjQ5MjY4MTY4NjE3Mjk2OSIsCiAgInBpY3R1cmUiOiAiaHR0cHM6"
	    "Ly9saDMuZ29vZ2xldXNlcmNvbnRlbnQuY29tLy1pOUc3U1V2S1FETS9BQUFBQUFBQU"
	    "FBSS9BQUFBQUFBQUFBQS9zeEFzTk5FVlJWZy9waG90by5qcGciCn0=."
	    "AlH8PGya9avWoGVkWOFWbMNiLdpSDQZqP-"
	    "OuGfIXHw1CZWjxfJInXYiRsKRZlvlXJA5fguaeNKZ1Q_RyDjNqRg==";
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *url = NULL, *options = NULL;
	oauth2_check_http_response_t resp = {.status_code = 200,
					     .body = get_eckey_pem};
	oauth2_check_http_server_t *srv = NULL;

	srv = oauth2_check_http_server_start(&resp);
	ck_assert_ptr_ne(srv, NULL);

	url = oauth2_stradd(NULL, oauth2_check_http_server_url(srv), "/ec_key",
			    NULL);
	options = oauth2_stradd(NULL, "alb_base_url", "=", url);
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "aws_alb",
	    "arn:aws:elasticloadbalancing:eu-central-1:006175940494:"
	    "loadbalancer/app/balancer1/181758ae2b0c3ede",
	    options);
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_check_http_server_stop(srv);
	oauth2_cfg_token_verify_free(_log, verify);
	oauth2_mem_free(options);
	oauth2_mem_free(url);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_token_introspection)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *url = NULL;
	oauth2_check_http_response_t resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{ \"active\": false }"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{ \"active\": true }"}};
	oauth2_check_http_server_t *srv = NULL;
	const oauth2_check_http_captured_t *cap = NULL;

	/* the third verify is served from the cache, so only two introspection
	 * requests actually reach the server */
	srv = oauth2_check_http_server_start_seq(resp, 2);
	ck_assert_ptr_ne(srv, NULL);

	url = oauth2_stradd(NULL, oauth2_check_http_server_url(srv),
			    "/introspection", NULL);

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "introspect", url,
	    "introspect.ssl_verify=false&introspect.params=key1%3Done%26key2%"
	    "3Dtwo");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, "bogus", &json_payload,
				 NULL);
	ck_assert_int_eq(rc, false);
	json_decref(json_payload);

	rc = oauth2_token_verify(_log, NULL, verify, valid_access_token,
				 &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);

	// get it from the cache
	rc = oauth2_token_verify(_log, NULL, verify, valid_access_token,
				 &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);

	// the first introspection request carried token=bogus and the
	// configured key2=two parameter
	cap = oauth2_check_http_server_captured(srv, 0);
	ck_assert_ptr_ne(cap, NULL);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_ptr_ne(strstr(cap->body, "token=bogus"), NULL);
	ck_assert_ptr_ne(strstr(cap->body, "key2=two"), NULL);

	oauth2_check_http_server_stop(srv);
	oauth2_cfg_token_verify_free(_log, verify);
	oauth2_mem_free(url);
}
END_TEST

START_TEST(test_oauth2_verify_token_status_code)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *url = NULL;
	oauth2_http_status_code_t status_code = 0;
	// https://tools.ietf.org/html/rfc7515#appendix-A.1: "exp" is 1300819380
	// i.e. long expired, and "verify.exp" defaults to "required"
	char *expired_jwt =
	    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
	    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0"
	    "dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
	    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	char *secret = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-"
		       "1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
	oauth2_check_http_response_t resp[3] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{ \"active\": false }"},
	    {.status_code = 403,
	     .content_type = "application/json",
	     .body = "{ \"error\": \"invalid_client\" }"},
	    {.status_code = 503,
	     .content_type = "application/json",
	     .body = "{ \"error\": \"unavailable\" }"}};
	oauth2_check_http_server_t *srv = NULL;

	// no verification configured at all
	rc = oauth2_token_verify(_log, NULL, NULL, expired_jwt, &json_payload,
				 &status_code);
	ck_assert_int_eq(rc, false);
	ck_assert_int_eq(status_code, 401);

	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "base64url",
						 secret, NULL);
	ck_assert_ptr_eq(rv, NULL);

	// local (JWT) verification failure: expired token
	status_code = 0;
	rc = oauth2_token_verify(_log, NULL, verify, expired_jwt, &json_payload,
				 &status_code);
	ck_assert_int_eq(rc, false);
	ck_assert_int_eq(status_code, 401);

	// local (JWT) verification failure: signature does not match; NB: the
	// signature has the length that HS256 dictates, so that this exercises
	// a rejected signature and nothing else
	status_code = 0;
	rc = oauth2_token_verify(_log, NULL, verify,
				 "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
				 "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAs"
				 "DQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0"
				 "cnVlfQ."
				 "AAAAtJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
				 &json_payload, &status_code);
	ck_assert_int_eq(rc, false);
	ck_assert_int_eq(status_code, 401);

	oauth2_cfg_token_verify_free(_log, verify);
	verify = NULL;

	srv = oauth2_check_http_server_start_seq(resp, 3);
	ck_assert_ptr_ne(srv, NULL);

	url = oauth2_stradd(NULL, oauth2_check_http_server_url(srv),
			    "/introspection", NULL);

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "introspect", url, "introspect.ssl_verify=false");
	ck_assert_ptr_eq(rv, NULL);

	// an inactive token is a 200 on the introspection call itself, which
	// must not leak into the status code returned to the caller
	status_code = 0;
	rc = oauth2_token_verify(_log, NULL, verify, "inactive", &json_payload,
				 &status_code);
	ck_assert_int_eq(rc, false);
	ck_assert_int_eq(status_code, 401);

	// an error status code returned by the introspection endpoint is
	// passed on to the caller as-is
	status_code = 0;
	rc = oauth2_token_verify(_log, NULL, verify, "forbidden", &json_payload,
				 &status_code);
	ck_assert_int_eq(rc, false);
	ck_assert_int_eq(status_code, 403);

	status_code = 0;
	rc = oauth2_token_verify(_log, NULL, verify, "unavailable",
				 &json_payload, &status_code);
	ck_assert_int_eq(rc, false);
	ck_assert_int_eq(status_code, 503);

	oauth2_check_http_server_stop(srv);
	oauth2_cfg_token_verify_free(_log, verify);
	oauth2_mem_free(url);
}
END_TEST

START_TEST(test_oauth2_verify_token_plain)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
		    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
		    "MN8eUaRUnYf0z3kU0xC_a8_b7jj7OVpoNAwmgu2KXJ8";
	json_t *json_payload = NULL;
	const char *rv = NULL;

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "plain", "0123456789abcdef0123456789abcdef",
	    "kid=mykid&verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

/*
 * A cached verification result belongs to the verifier that produced it.
 * All verifiers below use the default cache, as verifiers do unless
 * "verify.cache" says otherwise: once the first one has accepted (and
 * cached) the token, the ones that would reject it themselves - a required
 * audience the token does not carry, a different key - must still do so,
 * instead of finding the first one's result under the token.
 */
START_TEST(test_oauth2_verify_cache_bound_to_verifier)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *accepts = NULL, *same = NULL, *clone = NULL;
	oauth2_cfg_token_verify_t *other_aud = NULL, *other_key = NULL;
	oauth2_cfg_token_verify_t *chain = NULL;
	// no "aud" claim, HS256 over the secret below
	char *jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
		    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
		    "MN8eUaRUnYf0z3kU0xC_a8_b7jj7OVpoNAwmgu2KXJ8";
	char *secret = "0123456789abcdef0123456789abcdef";
	char *options = "kid=mykid&verify.exp=skip";
	json_t *json_payload = NULL;
	const char *rv = NULL;

	rv = oauth2_cfg_token_verify_add_options(_log, &accepts, "plain",
						 secret, options);
	ck_assert_ptr_eq(rv, NULL);
	rv = oauth2_cfg_token_verify_add_options(_log, &same, "plain", secret,
						 options);
	ck_assert_ptr_eq(rv, NULL);
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &other_aud, "plain", secret,
	    "kid=mykid&verify.exp=skip&aud=another-resource");
	ck_assert_ptr_eq(rv, NULL);
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &other_key, "plain", "ffffffffffffffffffffffffffffffff",
	    options);
	ck_assert_ptr_eq(rv, NULL);

	// accepted, and cached from here on
	rc = oauth2_token_verify(_log, NULL, accepts, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);
	json_payload = NULL;

	// a verifier that requires an audience the token does not have
	rc = oauth2_token_verify(_log, NULL, other_aud, jwt, &json_payload,
				 NULL);
	ck_assert_int_eq(rc, false);
	ck_assert_ptr_eq(json_payload, NULL);

	// a verifier with a key that did not sign the token
	rc = oauth2_token_verify(_log, NULL, other_key, jwt, &json_payload,
				 NULL);
	ck_assert_int_eq(rc, false);
	ck_assert_ptr_eq(json_payload, NULL);

	// in a chain, the rejecting verifier does not pick up the result of
	// the accepting one either, but the chain as a whole accepts
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &chain, "plain", "ffffffffffffffffffffffffffffffff", options);
	ck_assert_ptr_eq(rv, NULL);
	rv = oauth2_cfg_token_verify_add_options(_log, &chain, "plain", secret,
						 options);
	ck_assert_ptr_eq(rv, NULL);
	rc = oauth2_token_verify(_log, NULL, chain, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);
	json_payload = NULL;

	// the same configuration is the same verifier, as is a clone of it,
	// which is what a merged per-directory configuration holds
	rc = oauth2_token_verify(_log, NULL, same, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);
	json_payload = NULL;

	clone = oauth2_cfg_token_verify_clone(_log, other_aud);
	rc = oauth2_token_verify(_log, NULL, clone, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, false);
	ck_assert_ptr_eq(json_payload, NULL);

	oauth2_cfg_token_verify_free(_log, clone);
	clone = oauth2_cfg_token_verify_clone(_log, accepts);
	rc = oauth2_token_verify(_log, NULL, clone, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);

	oauth2_cfg_token_verify_free(_log, clone);
	oauth2_cfg_token_verify_free(_log, chain);
	oauth2_cfg_token_verify_free(_log, other_key);
	oauth2_cfg_token_verify_free(_log, other_aud);
	oauth2_cfg_token_verify_free(_log, same);
	oauth2_cfg_token_verify_free(_log, accepts);
}
END_TEST

START_TEST(test_oauth2_verify_token_base64)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
		    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
		    "lnI9tTPme9fcefeQxe-bP0VqZJKR3mW1UmGrh2o7BnE";
	json_t *json_payload = NULL;
	const char *rv = NULL;

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "base64",
	    "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=", "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_token_base64url)
{
	// https://tools.ietf.org/html/rfc7515#appendix-A with iat/exp
	// validation set to false
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
		    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly"
		    "9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-"
		    "mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	json_t *json_payload = NULL;
	const char *rv = NULL;

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "base64url",
	    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-"
	    "1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
	    "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_token_hex)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
		    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0."
		    "oHIgl_L3kPyHH0Sm6SVxGW99gA5Pm96LVurKkGEh2HA";
	json_t *json_payload = NULL;
	const char *rv = NULL;

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "hex",
	    "4142434445464748494a4b4c4d4e4f505152535455565758595a353433323130",
	    "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_token_pem)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiJSUzI1NiJ9."
	    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
	    "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
	    "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7"
	    "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4"
	    "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K"
	    "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv"
	    "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB"
	    "p0igcN_IoypGlUPQGe77Rw";
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *pem =
	    "-----BEGIN CERTIFICATE-----\n"
	    "MIICwzCCAaugAwIBAgIBADANBgkqhkiG9w0BAQQFADAlMQswCQYDVQQGEwJOTDEW\n"
	    "MBQGA1UEAwwNWm1hcnRab25lIElBTTAeFw0xOTAyMDcxOTI4MTFaFw0yMDAyMDcx\n"
	    "OTI4MTFaMCUxCzAJBgNVBAYTAk5MMRYwFAYDVQQDDA1abWFydFpvbmUgSUFNMIIB\n"
	    "IjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAofgWCuLjybRlzo0tZWJjNiuS\n"
	    "fb4p4fAkd/wWJcyQoTbji9k0l8W26mPddxHmfHQp+Vaw+4qPCJrcS2mJPMEzP1Pt\n"
	    "0Bm4d4QlL+yRT+SFd2lZS+pCgNMsD1W/YpRPEwOWvG6b32690r2jZ47soMZo9wGz\n"
	    "jb/7OMg0LOL+bSf63kpaSHSXndS5z5rexMdbBYUsLA9e+KXBdQOS+UTo7WTBEMa2\n"
	    "R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6/I5IhlJH7aGhyxXFvUK\n"
	    "+DWNmoudF8NAco9/h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQID\n"
	    "AQABMA0GCSqGSIb3DQEBBAUAA4IBAQB8USZJ2O2um7QXYKJmI1YpeV1UCoqwl8zs\n"
	    "Ow6oMxppGRd8ZiOI4N+fYvRkZmdLDlvg/Xww0Z6sNT0HDlS0otbUhiYBg9fQb44v\n"
	    "Rx3lLXeziHoprzP/SApf5lFUJmzvfbsyKKRFsmkpGWbtkWKDHxk1BA/4symkoifC\n"
	    "OE8+GbbdaDXthPDEsrLNnTpH5mLrWZ4+Ulp7FQiB3okXnL/wasiMufRZdEhUPLdP\n"
	    "KS/Ch2wudSukzgin9K0GsvdM64I70tLyHRPtkIAorm5RwgGJvO5lHD/2W1hjIun0\n"
	    "aItLpLaBsJJKaMxUVbt6pGopRRQnCHscUxKZZEJDm6Qjiuw66iUW\n"
	    "-----END CERTIFICATE-----\n";

	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "pem", pem,
						 "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_token_pubkey)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiJSUzI1NiJ9."
	    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
	    "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
	    "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7"
	    "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4"
	    "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K"
	    "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv"
	    "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB"
	    "p0igcN_IoypGlUPQGe77Rw";
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *pubkey =
	    "-----BEGIN PUBLIC KEY-----\n"
	    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAofgWCuLjybRlzo0tZWJj\n"
	    "NiuSfb4p4fAkd/wWJcyQoTbji9k0l8W26mPddxHmfHQp+Vaw+4qPCJrcS2mJPMEz\n"
	    "P1Pt0Bm4d4QlL+yRT+SFd2lZS+pCgNMsD1W/YpRPEwOWvG6b32690r2jZ47soMZo\n"
	    "9wGzjb/7OMg0LOL+bSf63kpaSHSXndS5z5rexMdbBYUsLA9e+KXBdQOS+UTo7WTB\n"
	    "EMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6/I5IhlJH7aGhyxX\n"
	    "FvUK+DWNmoudF8NAco9/h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXp\n"
	    "oQIDAQAB\n"
	    "-----END PUBLIC KEY-----";

	rv = oauth2_cfg_token_verify_add_options(_log, &verify, "pubkey",
						 pubkey, "verify.exp=skip");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);

	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
}
END_TEST

START_TEST(test_oauth2_verify_token_metadata)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	json_t *json_payload = NULL;
	const char *rv = NULL;
	char *url = NULL, *base_url = NULL, *metadata_json = NULL;
	int port = 0;
	char numbuf[16];
	oauth2_check_http_server_t *srv = NULL;

	/* the metadata document must advertise endpoints on the very server
	 * that serves it, so reserve the port first and bind to it */
	port = oauth2_check_http_free_port();
	ck_assert_int_ne(port, 0);
	oauth2_snprintf(numbuf, sizeof(numbuf), "%d", port);
	base_url = oauth2_stradd(NULL, "http://127.0.0.1:", numbuf, NULL);
	metadata_json = build_metadata_json(base_url);

	/* one connection per outbound request, in order: discovery (#0), then
	 * introspect "bogus" (#1) and introspect valid_access_token (#2), then
	 * for the JWT a jwks fetch (#3) and a fall-through introspect (#4). The
	 * second verify config reuses the globally cached discovery/jwks and
	 * repeated verifies hit the verification cache, so no further requests
	 * are made; set OAUTH2_CHECK_HTTP_TRACE=1 to print the sequence */
	oauth2_check_http_response_t resp[] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = metadata_json},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{ \"active\": false }"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{ \"active\": true }"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = get_jwks_uri_json},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{ \"active\": false }"}};

	srv = oauth2_check_http_server_start_at(port, resp,
						sizeof(resp) / sizeof(resp[0]));
	ck_assert_ptr_ne(srv, NULL);

	url = oauth2_stradd(NULL, base_url, "/.well-known/oauth2-configuration",
			    NULL);

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "metadata", url,
	    "verify.exp=skip&verify.iss=required&introspect.params=key2%3Dtwo");
	ck_assert_ptr_eq(rv, NULL);

	// reference token

	rc = oauth2_token_verify(_log, NULL, verify, "bogus", &json_payload,
				 NULL);
	ck_assert_int_eq(rc, false);
	json_decref(json_payload);

	rc = oauth2_token_verify(_log, NULL, verify, valid_access_token,
				 &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);
	// get it from the cache
	rc = oauth2_token_verify(_log, NULL, verify, valid_access_token,
				 &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);

	// jwt token

	char *jwt =
	    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0."
	    "eyJzY29wZSI6W10sImNsaWVudF9pZF9uYW1lIjoicm9fY2xpZW50IiwiYWdpZCI6Im"
	    "4zak1UazdXSDVVSU9FTWNEZEZPSVR5eFZ2VW1XRHVyIiwiT3JnTmFtZSI6IlBpbmcg"
	    "SWRlbnRpdHkgQ29ycG9yYXRpb24iLCJjbmYiOnsieDV0I1MyNTYiOiJsNnU5S1VDZ0"
	    "I2UHpHdklpTS0tWEYwTHF3N1ZYejdvQWtoUkhhbEZqOGkwIn0sIlVzZXJuYW1lIjoi"
	    "am9lIiwiZXhwIjoxNTQyMTI5NzgzfQ.MUghlaVxy5ij3HODBl6spAA-h6W7D-"
	    "PoKyhDfR5DnODQqwb5zaqba2pWyJ0d6-4AQfQ6dIe0jfwQeUrPTu2DZLtk3H-"
	    "noCSjtXrFV_RFNfz9kqdEXwkVZAX8H_ySrYFcAx3Ac9C8bZzjRUM6c4emql-"
	    "I6T1fVGqO_"
	    "bVUsWbPmPtNanq3UyqTrlDwQ6weO0ZbLH9tcDpZD4ojNCJjkHa3lvjwYzPNwlAI6a_"
	    "DGng-7rgrobhOiaAgBAwLhq9fvTtM2MWNmWXmUCymq3nGqG_d_t5i_"
	    "x7Zf28T3ejzEX-ETefpTENX7BJ57-vQbAeECRTIo_LhzKTaDkiZWpf6JgraQg";

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, false);
	json_decref(json_payload);

	oauth2_cfg_token_verify_free(_log, verify);
	verify = NULL;

	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "metadata", url,
	    "verify.exp=skip&verify.iss=optional&introspect.params=key2%3Dtwo");
	ck_assert_ptr_eq(rv, NULL);

	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);

	// get it from the cache
	rc = oauth2_token_verify(_log, NULL, verify, jwt, &json_payload, NULL);
	ck_assert_int_eq(rc, true);
	json_decref(json_payload);

	ck_assert_int_eq(oauth2_check_http_server_request_count(srv), 5);

	oauth2_check_http_server_stop(srv);
	oauth2_cfg_token_verify_free(_log, verify);
	oauth2_mem_free(url);
	oauth2_mem_free(base_url);
	oauth2_mem_free(metadata_json);
}
END_TEST

START_TEST(test_oauth2_verify_jwk_mtls)
{
	bool rc = false;
	oauth2_cfg_token_verify_t *verify = NULL;
	char *jwt =
	    "eyJhbGciOiAiUlMyNTYifQ."
	    "ewogICJpc3MiOiAiaHR0cHM6Ly9zZXJ2ZXIuZXhhbXBsZS5jb20iLAogICJzdWIiOi"
	    "AidHkud2ViYkBleGFtcGxlLmNvbSIsCiAgImV4cCI6IDE0OTM3MjY0MDAsCiAgIm5i"
	    "ZiI6IDE0OTM3MjI4MDAsCiAgImNuZiI6eyJ4NXQjUzI1NiI6IkE0RHRMMkptVU1oQX"
	    "N2Smo1dEt5bjY0U3F6bXVYYk1ySmEwbjc2MXk1djAifQp9.K5g_"
	    "fMQkl6g9qo2uGDYDLrlQaTk_aEmP3601IYeVWrezftobh5IClflB-"
	    "9YYvIU1O4Bswpl5bvBdkN7G7UXCwrzI6fFSVMvYqTxe0WlmLAnVH_RPqZ6Gxw_"
	    "SpgemmXg8EPfDwa-14H5O-4S9a0JIE7Q1PBLsvqMhmO2WhpQFCvxnXJ1ho0m_"
	    "dDH95y3ukJqvTe1mWwdd7K79GRnf4oFIi_"
	    "Xm7iHOYYwEXwA1XNQgLcxbaGUKaA8N4yVLj2Q43JtxN7AUDQyfEhfzx5JhcQQ4t8gU"
	    "GhovGvHh7LAYwpY8Ea6r3y2LSazhTm8cFFix1L6T5vFNH3MUFn2ouR8UDGA87Q";
	char *jwk = "{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"n\":"
		    "\"ym7jipmB37CgdonwGFVRuZmRfCl3lVh91fmm5CXHcNlUFZNR3D6Q9r63"
		    "PpGRnfSsX3dOweh8BXd2AJ3mxvcE4z9xH--tA5EaOGI7IVF0Ip_"
		    "i3flGg85xOADlb8rX3ez1NqkqMVJeeJypKhCCDNfvu_"
		    "MXSdPLglU969YQF5xKAK8VFRfI6EfxxrZ_3Dvt2CKDV4LTPPJe9KI2_"
		    "LuLQFBJ3MzlCTVxY6gyaljrWaDq7q5Lt3GB1KYS0Yd8COEQwsclOLm0Tdd"
		    "hg4cle-DfaTMi7xsTZsPKyac5x17Y4N4isHhZULuWHX7o1bs809xcj-_-"
		    "YCRq6C61je_mzFhuF4pczw\",\"e\":\"AQAB\"}";
	json_t *json_payload = NULL;
	oauth2_http_request_t *request = NULL;
	const char *rv = NULL;
	rv = oauth2_cfg_token_verify_add_options(
	    _log, &verify, "jwk", jwk,
	    "verify.exp=skip&type=mtls&mtls.policy=required");
	ck_assert_ptr_eq(rv, NULL);

	request = oauth2_http_request_init(_log);
	oauth2_http_request_scheme_set(_log, request, "https");
	oauth2_http_request_hostname_set(_log, request, "resource.example.org");
	// oauth2_http_request_port_set();
	oauth2_http_request_path_set(_log, request, "/protectedresource");
	oauth2_http_request_method_set(_log, request, OAUTH2_HTTP_METHOD_GET);

	oauth2_http_request_context_set(
	    _log, request, OAUTH2_TLS_CERT_VAR_NAME,
	    "-----BEGIN "
	    "CERTIFICATE-----"
	    "\nMIIBBjCBrAIBAjAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDARtdGxzMB4X"
	    "DTE4MTAxODEyMzcwOVoXDTIyMDUwMjEyMzcwOVowDzENMAsGA1UEAwwEbX"
	    "RsczBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNcnyxwqV6hY8QnhxxzF"
	    "Q03C7HKW9OylMbnQZjjJ/Au08/"
	    "coZwxS7LfA4vOLS9WuneIXhbGGWvsDSb0tH6IxLm8wCgYIKoZIzj0EAwID"
	    "SQAwRgIhAP0RC1E+vwJD/D1AGHGzuri+hlV/"
	    "PpQEKTWUVeORWz83AiEA5x2eXZOVbUlJSGQgjwD5vaUaKlLR50Q2DmFfQj"
	    "1L+SY=\n-----END CERTIFICATE-----");

	rc = oauth2_token_verify(_log, request, verify, jwt, &json_payload,
				 NULL);
	ck_assert_int_eq(rc, true);

	oauth2_http_request_free(_log, request);
	oauth2_cfg_token_verify_free(_log, verify);
	json_decref(json_payload);
	/*
	oauth2_nv_list_free(_log, params);
	*/
}
END_TEST

Suite *oauth2_check_oauth2_suite()
{
	Suite *s = suite_create("oauth2");
	TCase *c = tcase_create("core");

	tcase_add_checked_fixture(c, setup, teardown);
	tcase_add_test(c, test_oauth2_auth_client_secret_basic);
	tcase_add_test(c, test_oauth2_auth_client_secret_post);
	tcase_add_test(c, test_oauth2_auth_client_secret_jwt);
	tcase_add_test(c, test_oauth2_auth_private_key_jwt);
	tcase_add_test(c, test_oauth2_auth_client_cert);
	tcase_add_test(c, test_oauth2_auth_http_basic);
	tcase_add_test(c, test_oauth2_auth_none);
	tcase_add_test(c, test_oauth2_verify_clone);
	tcase_add_test(c, test_oauth2_verify_jwks_uri);
	tcase_add_test(c, test_oauth2_verify_jwk);
	tcase_add_test(c, test_oauth2_verify_jwk_dpop);
	tcase_add_test(c, test_oauth2_verify_jwk_dpop_chained);
	tcase_add_test(c, test_oauth2_verify_dpop_private_key_rejected);
	tcase_add_test(c, test_oauth2_dpop_branches);
	tcase_add_test(c, test_oauth2_verify_eckey_uri);
	tcase_add_test(c, test_oauth2_verify_aws_alb);
	tcase_add_test(c, test_oauth2_verify_token_introspection);
	tcase_add_test(c, test_oauth2_verify_token_status_code);
	tcase_add_test(c, test_oauth2_verify_token_plain);
	tcase_add_test(c, test_oauth2_verify_cache_bound_to_verifier);
	tcase_add_test(c, test_oauth2_verify_token_base64);
	tcase_add_test(c, test_oauth2_verify_token_base64url);
	tcase_add_test(c, test_oauth2_verify_token_hex);
	tcase_add_test(c, test_oauth2_verify_token_pem);
	tcase_add_test(c, test_oauth2_verify_token_pubkey);
	tcase_add_test(c, test_oauth2_verify_token_metadata);
	tcase_add_test(c, test_oauth2_verify_jwk_mtls);

	suite_add_tcase(s, c);

	return s;
}
