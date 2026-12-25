-module(test_oidc_config_extra).
-behaviour(nova_auth_oidc).

-export([config/0]).

config() ->
    #{
        providers => #{
            authentik => #{
                issuer => ~"https://auth.example.com/application/o/myapp",
                client_id => ~"test-client-id",
                client_secret => ~"test-client-secret",
                extra_params => #{~"prompt" => ~"login"}
            }
        }
    }.
