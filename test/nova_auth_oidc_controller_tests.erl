-module(nova_auth_oidc_controller_tests).
-include_lib("eunit/include/eunit.hrl").

setup() ->
    nova_auth_oidc:invalidate_cache(test_oidc_config_extra),
    nova_auth_oidc:invalidate_cache(test_oidc_config),
    stunt:new(nova_session, [passthrough]),
    stunt:new(oidcc, [passthrough]),
    stunt:expect(nova_session, set, fun(_Req, _Key, _Value) -> ok end),
    stunt:expect(oidcc, create_redirect_url, fun(_Worker, _ClientId, _Secret, Opts) ->
        self() ! {redirect_opts, Opts},
        {ok, ~"https://idp.test/authorize"}
    end),
    ok.

cleanup(_) ->
    stunt:unload(oidcc),
    stunt:unload(nova_session),
    nova_auth_oidc:invalidate_cache(test_oidc_config_extra),
    nova_auth_oidc:invalidate_cache(test_oidc_config).

login_test_() ->
    {foreach, fun setup/0, fun cleanup/1, [
        fun extra_params/0,
        fun no_extra_params/0
    ]}.

extra_params() ->
    ?assertEqual({redirect, ~"https://idp.test/authorize"}, login(test_oidc_config_extra)),
    ?assertEqual([{~"prompt", ~"login"}], maps:get(url_extension, opts())).

no_extra_params() ->
    ?assertEqual({redirect, ~"https://idp.test/authorize"}, login(test_oidc_config)),
    ?assertEqual([], maps:get(url_extension, opts(), [])).

login(AuthMod) ->
    _ = nova_auth_oidc:config(AuthMod),
    Req = #{bindings => #{provider => ~"authentik"}, auth_mod => AuthMod},
    nova_auth_oidc_controller:login(nova_auth_oidc_test_typing:ill_typed(Req)).

opts() ->
    receive
        {redirect_opts, Opts} -> Opts
    after 1000 -> error(create_redirect_url_not_called)
    end.
