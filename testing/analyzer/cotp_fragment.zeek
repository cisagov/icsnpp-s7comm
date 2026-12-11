# @TEST-EXEC: zeek -C -r ${TRACES}/cotp_fragment.pcap %INPUT
# @TEST-EXEC: btest-diff cotp.log
#
# @TEST-DOC: COTP transport-layer fields in cotp.log. Derived from snap7.pcap with the
# @TEST-DOC: End-of-TSDU bit cleared on the first DT TPDU, so cotp.log reports it as a
# @TEST-DOC: non-final fragment (eot=F) while the remaining DT TPDUs report eot=T.

@load icsnpp/s7comm
