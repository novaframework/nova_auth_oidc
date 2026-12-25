-module(nova_auth_oidc_plugin_tests).

-include_lib("eunit/include/eunit.hrl").

redirect_option_test() ->
    Req = req(),
    Opts = #{on_unauthorized => {redirect, ~"/login"}},
    ?assertEqual(
        {stop, {reply, 302, [{~"location", ~"/login"}], ~""}, Req, st},
        nova_auth_oidc_plugin:pre_request(Req, #{}, Opts, st)
    ).

status_option_test() ->
    Req = req(),
    Opts = #{on_unauthorized => {status, 401}},
    ?assertEqual(
        {stop, {reply, 401, ~""}, Req, st},
        nova_auth_oidc_plugin:pre_request(Req, #{}, Opts, st)
    ).

provider_login_redirect_test() ->
    Req = req(),
    Opts = #{auth_mod => test_oidc_config, provider => authentik},
    ?assertEqual(
        {stop, {reply, 302, [{~"location", ~"/auth/authentik/login"}], ~""}, Req, st},
        nova_auth_oidc_plugin:pre_request(Req, #{}, Opts, st)
    ),
    nova_auth_oidc:invalidate_cache(test_oidc_config).

default_status_test() ->
    Req = req(),
    ?assertEqual(
        {stop, {reply, 401, ~""}, Req, st},
        nova_auth_oidc_plugin:pre_request(Req, #{}, #{}, st)
    ).

plugin_info_test() ->
    ok = load_app(),
    {ok, Vsn} = application:get_key(nova_auth_oidc, vsn),
    #{version := Version, url := Url} = nova_auth_oidc_plugin:plugin_info(),
    ?assertEqual(list_to_binary(Vsn), Version),
    ?assertEqual(~"https://github.com/novaframework/nova_auth_oidc", Url).

load_app() ->
    case application:load(nova_auth_oidc) of
        ok -> ok;
        {error, {already_loaded, nova_auth_oidc}} -> ok
    end.

req() ->
    nova_auth_oidc_test_typing:ill_typed(#{headers => #{}}).
