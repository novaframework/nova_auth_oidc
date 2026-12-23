-module(nova_auth_oidc_introspect_tests).

-include_lib("eunit/include/eunit.hrl").

record_matches_oidcc_test() ->
    ?assertEqual(fields(oidcc_token_introspection), fields(nova_auth_oidc_introspect)).

fields(Mod) ->
    {Mod, Beam, _} = code:get_object_code(Mod),
    {ok, {Mod, [{abstract_code, {raw_abstract_v1, Forms}}]}} =
        beam_lib:chunks(Beam, [abstract_code]),
    [Fields] = [F || {attribute, _, record, {oidcc_token_introspection, F}} <- Forms, is_list(F)],
    [field_name(F) || F <- Fields].

field_name({typed_record_field, Field, _Type}) -> field_name(Field);
field_name({record_field, _, {atom, _, Name}}) -> Name;
field_name({record_field, _, {atom, _, Name}, _Default}) -> Name.
