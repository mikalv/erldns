%% Copyright (c) 2012-2018, DNSimple Corporation
%%
%% Permission to use, copy, modify, and/or distribute this software for any
%% purpose with or without fee is hereby granted, provided that the above
%% copyright notice and this permission notice appear in all copies.
%%
%% THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
%% WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
%% MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
%% ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
%% WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
%% ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
%% OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

%% @doc AXFR zone transfer implementation.
%%
%% Handles full zone transfers per RFC 5936. The AXFR response contains:
%% SOA record, all zone records, trailing SOA record.
%%
%% Access control is configured via application env:
%%   {erldns, [{axfr_allowed_ips, [<<"193.150.121.3">>, ...]}]}
-module(erldns_axfr).

-include_lib("dns_erlang/include/dns.hrl").
-include("erldns.hrl").

-export([
  is_axfr_query/1,
  is_allowed/1,
  handle_axfr/4,
  optionally_append_soa/1
]).

%% @doc Check if a decoded DNS message is an AXFR query.
-spec is_axfr_query(dns:message()) -> {true, dns:dname()} | false.
is_axfr_query(Message) when is_record(Message, dns_message) ->
  case Message#dns_message.questions of
    [Q|_] when Q#dns_query.type =:= ?DNS_TYPE_AXFR_NUMBER -> {true, Q#dns_query.name};
    _ -> false
  end;
is_axfr_query(_) -> false.

%% @doc Check if the requesting host IP is allowed for AXFR.
%% Reads allowed IPs from application:get_env(erldns, axfr_allowed_ips).
-spec is_allowed(inet:ip_address()) -> boolean().
is_allowed(Host) ->
  case application:get_env(erldns, axfr_allowed_ips) of
    {ok, AllowedIPs} when is_list(AllowedIPs) ->
      HostStr = inet:ntoa(Host),
      lists:any(fun(IP) ->
        IPStr = normalize_ip(IP),
        HostStr =:= IPStr
      end, AllowedIPs);
    _ ->
      false
  end.

%% @doc Handle an AXFR query: ACL check, build full zone response, send on socket.
-spec handle_axfr(dns:message(), dns:dname(), gen_tcp:socket(), inet:ip_address()) -> ok | {error, term()}.
handle_axfr(Message, Qname, Socket, Address) ->
  case is_allowed(Address) of
    false ->
      lager:warning("AXFR denied for ~p on zone ~p", [inet:ntoa(Address), Qname]),
      Response = Message#dns_message{
        qr = true, aa = false, rc = ?DNS_RCODE_REFUSED,
        answers = [], authority = [], additional = [],
        anc = 0, auc = 0, adc = 0
      },
      send_tcp_response(Socket, Response);
    true ->
      do_handle_axfr(Message, Qname, Socket, Address)
  end.

do_handle_axfr(Message, Qname, Socket, Address) ->
  case erldns_zone_cache:get_authority(Qname) of
    {ok, Authority} when length(Authority) > 0 ->
      SoaRR = lists:last(Authority),
      AllRecords = erldns_zone_cache:get_zone_records(Qname),
      %% Remove SOA from AllRecords since we add it explicitly at start+end
      NonSoaRecords = lists:filter(
        fun(R) -> R#dns_rr.type =/= ?DNS_TYPE_SOA_NUMBER end,
        AllRecords),
      %% AXFR format per RFC 5936: SOA, all records, trailing SOA
      Answers = [SoaRR] ++ NonSoaRecords ++ [SoaRR],
      lager:info("AXFR transfer for ~p to ~p: ~p records",
                 [Qname, inet:ntoa(Address), length(Answers)]),
      Response = Message#dns_message{
        qr = true,
        aa = true,
        rc = ?DNS_RCODE_NOERROR,
        answers = Answers,
        anc = length(Answers),
        authority = [],
        auc = 0,
        additional = [],
        adc = 0
      },
      send_tcp_response(Socket, Response);
    _ ->
      lager:warning("AXFR refused for ~p: zone not found", [Qname]),
      Response = Message#dns_message{
        qr = true, aa = false, rc = ?DNS_RCODE_REFUSED,
        answers = [], authority = [], additional = [],
        anc = 0, auc = 0, adc = 0
      },
      send_tcp_response(Socket, Response)
  end.

send_tcp_response(Socket, Response) ->
  EncodedMessage = erldns_encoder:encode_message(Response),
  BinLength = byte_size(EncodedMessage),
  TcpEncodedMessage = <<BinLength:16, EncodedMessage/binary>>,
  gen_tcp:send(Socket, TcpEncodedMessage).

%% @private Normalize IP to charlist for comparison.
normalize_ip(IP) when is_binary(IP) -> binary_to_list(IP);
normalize_ip(IP) when is_list(IP) -> IP;
normalize_ip(IP) when is_tuple(IP) -> inet:ntoa(IP).

%% @doc If the message is an AXFR request then append the SOA record.
%% Kept for backward compatibility but AXFR is now handled in handle_axfr/4.
optionally_append_soa(Message) ->
  optionally_append_soa(Message, Message#dns_message.questions).
optionally_append_soa(Message, []) ->
  Message;
optionally_append_soa(Message, [Q|Rest]) ->
  case Q#dns_query.type of
    ?DNS_TYPE_AXFR_NUMBER -> Message; %% Already handled by handle_axfr
    _ -> optionally_append_soa(Message, Rest)
  end.
