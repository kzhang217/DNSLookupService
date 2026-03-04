package ca.ubc.cs.cs317.dnslookup;

import java.net.*;
import java.util.*;

import static ca.ubc.cs.cs317.dnslookup.DNSMessage.MAX_DNS_MESSAGE_LENGTH;

public class DNSLookupService {

    public static final int DEFAULT_DNS_PORT = 53;
    private static final int MAX_INDIRECTION_LEVEL_NS = 10;
    private static final int MAX_QUERY_ATTEMPTS = 3;
    private static final int SO_TIMEOUT = 5000;

    private final DNSCache cache = DNSCache.getInstance();
    private final Random random = new Random();
    private final DNSVerbosePrinter verbose;
    private final DatagramSocket socket;

    /**
     * Creates a new lookup service. Also initializes the datagram socket object with a default timeout.
     *
     * @param verbose    A DNSVerbosePrinter listener object with methods to be called at key events in the query
     *                   processing.
     * @throws SocketException      If a DatagramSocket cannot be created.
     * @throws UnknownHostException If the nameserver is not a valid server.
     */
    public DNSLookupService(DNSVerbosePrinter verbose) throws SocketException, UnknownHostException {
        this.verbose = verbose;
        socket = new DatagramSocket();
        socket.setSoTimeout(SO_TIMEOUT);
    }

    /**
     * Closes the lookup service and related sockets and resources.
     */
    public void close() {
        socket.close();
    }

    /**
     * Answers one question.  If there are valid (not expired) results in the cache, returns these results.
     * Otherwise it chooses the best nameserver to query, retrieves results from that server
     * (using individualQueryProcess which adds all the results to the cache) and repeats until either:
     *   the cache contains an answer to the query, or
     *   the cache contains an answer to the query that is a CNAME record rather than the requested type, or
     *   every "best" nameserver in the cache has already been tried.
     *
     *  @param question Host name and record type/class to be used for the query.
     */
    public Collection<ResourceRecord> iterativeQuery(DNSQuestion question)
            throws DNSErrorException {

        Set<ResourceRecord> collected = new LinkedHashSet<>();
        Set<InetAddress> tried = new HashSet<>();

        // go from root servers down step by step
        for (int depth = 0; depth < MAX_INDIRECTION_LEVEL_NS; depth++) {

            // check cache first
            List<ResourceRecord> cachedNow = cache.getCachedResults(question);
            if (!cachedNow.isEmpty()) {
                collected.addAll(cachedNow);
                return collected;
            }

            // find best nameservers for this domain
            List<ResourceRecord> bestNS = cache.getBestNameservers(question);
            if (bestNS.isEmpty()) return collected;

            // make sure nameservers have IPs
            List<ResourceRecord> nsWithA = cache.filterByKnownIPAddress(bestNS);
            if (nsWithA.isEmpty()) {
                for (ResourceRecord ns : bestNS) {
                    DNSQuestion nsA = new DNSQuestion(ns.getTextResult(), RecordType.A, RecordClass.IN);
                    try {
                        getResultsFollowingCNames(nsA, 3);
                    } catch (DNSErrorException ignored) { }
                }
                nsWithA = cache.filterByKnownIPAddress(bestNS);
            }

            boolean sent = false;

            // send query to each nameserver
            for (ResourceRecord aOfNs : nsWithA) {
                InetAddress ip = aOfNs.getInetResult();
                if (ip == null || tried.contains(ip)) continue;
                tried.add(ip);
                sent = true;

                Set<ResourceRecord> got = individualQueryProcess(question, ip);
                if (got != null) collected.addAll(got);

                // stop if answer found
                List<ResourceRecord> after = cache.getCachedResults(question);
                if (!after.isEmpty()) {
                    collected.addAll(after);
                    return collected;
                }
            }

            // no query sent or no progress to stop
            if (!sent) return collected;
        }

        return collected;
    }

    /**
     * Examines a set of resource records to see if any of them are an answer to the given question.
     *
     * @param rrs       The set of resource records to be examined
     * @param question  The DNS question
     * @return          true if the collection of resource records contains an answer to the given question.
     */
    private boolean containsAnswer(Collection<ResourceRecord> rrs, DNSQuestion question) {
        for (ResourceRecord rr : rrs) {
            if (rr.getQuestion().equals(question) && rr.getRecordType() == question.getRecordType()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Finds all the results for a specific question. If there are valid (not expired) results in the cache, uses these
     * results, otherwise queries the nameserver for new records. If there are CNAME records associated to the question,
     * they are retrieved recursively for new records of the same type, and the returning set will contain both the
     * CNAME record and the resulting resource records of the indicated type.
     *
     * @param question             Host and record type to be used for search.
     * @param maxIndirectionLevels Number of CNAME indirection levels to support.
     * @return A set of resource records corresponding to the specific query requested.
     * @throws DNSErrorException If the number CNAME redirection levels exceeds the value set in
     *                           maxIndirectionLevels.
     */
    public Collection<ResourceRecord> getResultsFollowingCNames(DNSQuestion question, int maxIndirectionLevels)
            throws DNSErrorException {

        if (maxIndirectionLevels < 0) throw new DNSErrorException("CNAME indirection limit exceeded");

        Collection<ResourceRecord> directResults = iterativeQuery(question);
        if (containsAnswer(directResults, question)) {
            return directResults;
        }

        Set<ResourceRecord> newResults = new HashSet<>();
        for (ResourceRecord record : directResults) {
            newResults.add(record);
            if (record.getRecordType() == RecordType.CNAME) {
                newResults.addAll(getResultsFollowingCNames(
                        new DNSQuestion(record.getTextResult(), question.getRecordType(), question.getRecordClass()),
                        maxIndirectionLevels - 1));
            }
        }
        return newResults;
    }

    /**
     * Handles the process of sending an individual DNS query with a single question. Builds and sends the query (request)
     * message, then receives and parses the response. Received responses that do not match the requested transaction ID
     * are ignored. If no response is received after SO_TIMEOUT milliseconds, the request is sent again, with the same
     * transaction ID. The query should be sent at most MAX_QUERY_ATTEMPTS times, after which the function should return
     * without changing any values. If a response is received, all of its records are added to the cache.
     *
     * If the reply contains a non-zero Rcode value, then throw a DNSErrorException.
     *
     * The method verbose.printQueryToSend() must be called every time a new query message is about to be sent.
     *
     * @param question Host name and record type/class to be used for the query.
     * @param server   Address of the server to be used for the query.
     * @return If no response is received, returns null. Otherwise, returns a set of all resource records
     * received in the response.
     * @throws DNSErrorException if the Rcode in the response is non-zero
     */
    public Set<ResourceRecord> individualQueryProcess(DNSQuestion question, InetAddress server)
            throws DNSErrorException {


        // Build one DNS query (fixed txid for retries and TCP fallback)
        DNSMessage queryMsg = buildQuery(question);
        byte[] udpPayload = queryMsg.getUsed();
        int txid = queryMsg.getID();

        InetSocketAddress dst = new InetSocketAddress(server, DEFAULT_DNS_PORT);

        for (int attempt = 0; attempt < MAX_QUERY_ATTEMPTS; attempt++) {
            try {
                // --- send over UDP ---
                verbose.printQueryToSend("UDP", question, server, txid);
                DatagramPacket outPkt = new DatagramPacket(udpPayload, udpPayload.length, dst);
                socket.send(outPkt);

                // Keep receiving until we get a matching s or timeout
                while (true) {
                    byte[] buf = new byte[MAX_DNS_MESSAGE_LENGTH];
                    DatagramPacket inPkt = new DatagramPacket(buf, buf.length);
                    socket.receive(inPkt); // may timeout

                    DNSMessage resp = new DNSMessage(inPkt.getData(), inPkt.getLength());
                    if (resp.getID() != txid) {
                        // if not our response ignore and keep waiting
                        continue;
                    }

                    if (!resp.getQR()) continue;

                    try {
                        // Normal UDP response path
                        return processResponse(resp);
                    } catch (DNSReplyTruncatedException truncated) {
                        try (Socket tcp = new Socket()) {
                            tcp.connect(dst, SO_TIMEOUT);
                            tcp.setSoTimeout(SO_TIMEOUT);

                            // Send: 2-byte length prefix (big-endian) + DNS message
                            verbose.printQueryToSend("TCP", question, server, txid);
                            int len = udpPayload.length;
                            tcp.getOutputStream().write((len >>> 8) & 0xFF);
                            tcp.getOutputStream().write(len & 0xFF);
                            tcp.getOutputStream().write(udpPayload);
                            tcp.getOutputStream().flush();

                            // Receive: read 2-byte length, then read exactly respLen bytes
                            int b1 = tcp.getInputStream().read();
                            int b2 = tcp.getInputStream().read();
                            if (b1 < 0 || b2 < 0) {
                                throw new DNSErrorException("TCP length read failed");
                            }
                            int respLen = ((b1 & 0xFF) << 8) | (b2 & 0xFF);

                            java.io.InputStream in = tcp.getInputStream();
                            byte[] respBuf = new byte[respLen];
                            int off = 0;
                            while (off < respLen) {
                                int n = in.read(respBuf, off, respLen - off);
                                if (n < 0) throw new DNSErrorException("TCP body short");
                                off += n;
                            }

                            DNSMessage tcpResp = new DNSMessage(respBuf, respBuf.length);
                            // Parse TCP response via the same handler
                            return processResponse(tcpResp);
                        }
                    }
                }
            } catch (java.net.SocketTimeoutException to) {
                // UDP timeout on this attempt try again
            } catch (DNSErrorException e) {
                // Protocol error bubble up
                throw e;
            } catch (Exception e) {
                // Other I/O ignore this attempt and retry
            }
        }
        return null;
    }

    /**
     * Creates a DNSMessage containing a DNS query.
     * A random transaction ID must be generated and filled in the corresponding part of the query. The query
     * must be built as an iterative (non-recursive) request for a regular query with a single question. When the
     * function returns, the message's buffer's position (`message.buffer.position`) must be equivalent
     * to the size of the query data.
     *
     * @param question    Host name and record type/class to be used for the query.
     * @return The DNSMessage containing the query.
     */
    public DNSMessage buildQuery(DNSQuestion question) {
        /* TODO: To be implemented by the student */
        short s = (short) (random.nextInt(0x10000) & 0xFFFF);
        DNSMessage msg = new DNSMessage(s);
        msg.setRD(false);
        msg.addQuestion(question);
        return msg;
    }

    /**
     * Parses and processes a response received by a nameserver.
     *
     * If the reply contains a non-zero Rcode value, then throw a DNSErrorException.
     *
     * If the message has been truncated (the TC bit in the header is 1) then ignores the content of the message and
     * throws a DNSReplyTruncatedException.
     *
     * Adds all resource records found in the response message to the cache.
     * Calls methods in the verbose object at appropriate points of the processing sequence. Must be able
     * to properly parse records of the types: A, AAAA, NS, CNAME and MX (the priority field for MX may be ignored). Any
     * other unsupported record type must create a record object with the data represented as a hex string (see method
     * byteArrayToHexString).
     *
     * @param message The DNSMessage received from the server.
     * @return A set of all resource records received in the response.
     * @throws DNSErrorException if the Rcode value in the reply header is non-zero
     * @throws DNSReplyTruncatedException if the TC bit is 1 in the reply header
     */
    public Set<ResourceRecord> processResponse(DNSMessage message) throws DNSErrorException, DNSReplyTruncatedException {
        /* TODO: To be implemented by the student */
        // print response header info
        verbose.printResponseHeaderInfo(
                message.getID(),
                message.getAA(),
                message.getTC(),
                message.getRcode()
        );

        // check valid response
        if (!message.getQR()) throw new DNSErrorException("Not a response (QR=0)");
        if (message.getRcode() != 0) throw new DNSErrorException("Rcode error");
        if (message.getTC()) throw new DNSReplyTruncatedException("Reply truncated (TC=1)");

        // skip all questions
        int qd = message.getQDCount();
        for (int i = 0; i < qd; i++) message.getQuestion();

        Set<ResourceRecord> all = new LinkedHashSet<>();

        // read all answer, authority and additional sections
        int an = message.getANCount();
        int ns = message.getNSCount();
        int ar = message.getARCount();

        verbose.printAnswersHeader(an);
        for (int i = 0; i < an; i++) {
            ResourceRecord rr = message.getRR();
            cache.addResult(rr);
            all.add(rr);
            verbose.printIndividualResourceRecord(rr,
                    rr.getRecordType().getCode(),
                    rr.getQuestion().getRecordClass().getCode());
        }

        verbose.printNameserversHeader(ns);
        for (int i = 0; i < ns; i++) {
            ResourceRecord rr = message.getRR();
            cache.addResult(rr);
            all.add(rr);
            verbose.printIndividualResourceRecord(rr,
                    rr.getRecordType().getCode(),
                    rr.getQuestion().getRecordClass().getCode());
        }

        verbose.printAdditionalInfoHeader(ar);
        for (int i = 0; i < ar; i++) {
            ResourceRecord rr = message.getRR();
            cache.addResult(rr);
            all.add(rr);
            verbose.printIndividualResourceRecord(rr,
                    rr.getRecordType().getCode(),
                    rr.getQuestion().getRecordClass().getCode());
        }

        // return all records
        return all;
    }

    public static class DNSErrorException extends Exception {
        public DNSErrorException(String msg) {
            super(msg);
        }
    }

    public static class DNSReplyTruncatedException extends Exception {
        public DNSReplyTruncatedException(String msg) {
            super(msg);
        }
    }
}
