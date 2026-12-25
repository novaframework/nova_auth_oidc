-module(nova_auth_oidc_plugin).
-moduledoc ~"""
Nova plugin that protects routes by checking for an authenticated actor
in the session. Uses `nova_auth_actor` for session storage, making it
compatible with any auth strategy.

## Usage

```erlang
#{prefix => ~"/protected",
  plugins => [{pre_request, [{nova_auth_oidc_plugin, #{
      auth_mod => my_oidc_config,
      provider => authentik,
      on_unauthorized => {redirect, ~"/auth/authentik/login"}
  }}]}],
  routes => [...]}
```

## Options

- `auth_mod` -- OIDC config module (used to build login redirect URL)
- `provider` -- provider atom for redirect URL construction
- `on_unauthorized` -- action when no actor session exists:
  - `{redirect, Url}` -- redirect to login
  - `{status, Code}` -- return HTTP status (e.g., 401)
""".

-behaviour(nova_plugin).

-export([pre_request/4, post_request/4, plugin_info/0]).

-doc """
Let the request through when the session holds an actor, setting it as
`auth_data` on the request.

Otherwise stop the request according to `on_unauthorized`: `{redirect, Url}`
replies 302 to `Url` and `{status, Code}` replies `Code` with an empty body.
Without `on_unauthorized`, the plugin redirects to
`<auth_path_prefix>/<provider>/login` when `auth_mod` and `provider` are
both set, and replies 401 otherwise.
""".
-spec pre_request(cowboy_req:req(), term(), map(), term()) ->
    {ok, cowboy_req:req(), term()} | {stop, nova_plugin:reply(), cowboy_req:req(), term()}.
pre_request(Req, _Env, Options, State) ->
    case nova_auth_actor:fetch(Req) of
        {ok, Actor} ->
            {ok, Req#{auth_data => Actor}, State};
        {error, not_found} ->
            case resolve_unauthorized(Options) of
                {redirect, Url} when is_binary(Url) ->
                    {stop, {reply, 302, [{~"location", Url}], ~""}, Req, State};
                {status, Code} when is_integer(Code) ->
                    {stop, {reply, Code, ~""}, Req, State}
            end
    end.

-doc "No-op; returns the request unchanged.".
-spec post_request(cowboy_req:req(), term(), map(), term()) -> {ok, cowboy_req:req(), term()}.
post_request(Req, _Env, _Options, State) ->
    {ok, Req, State}.

-doc """
Return the plugin metadata Nova shows for this plugin. `version` is the
loaded application's `vsn`, or `<<"unknown">>` when the application is not
loaded.
""".
-spec plugin_info() -> map().
plugin_info() ->
    #{
        title => ~"Nova Auth OIDC Plugin",
        version => vsn(),
        url => ~"https://github.com/novaframework/nova_auth_oidc",
        authors => [~"Nova Team"],
        description => ~"Protects routes by requiring OIDC authentication",
        options => [
            {auth_mod, ~"OIDC config module"},
            {provider, ~"Provider atom for redirect URL"},
            {on_unauthorized, ~"Action: {redirect, Url} | {status, Code}"}
        ]
    }.

%%----------------------------------------------------------------------
%% Internal
%%----------------------------------------------------------------------

vsn() ->
    case application:get_key(nova_auth_oidc, vsn) of
        {ok, Vsn} -> unicode:characters_to_binary(Vsn);
        undefined -> ~"unknown"
    end.

resolve_unauthorized(#{on_unauthorized := Action}) ->
    Action;
resolve_unauthorized(#{auth_mod := AuthMod, provider := Provider}) ->
    #{auth_path_prefix := Prefix} = nova_auth_oidc:config(AuthMod),
    ProviderBin = atom_to_binary(Provider),
    {redirect, <<Prefix/binary, "/", ProviderBin/binary, "/login">>};
resolve_unauthorized(_) ->
    {status, 401}.
