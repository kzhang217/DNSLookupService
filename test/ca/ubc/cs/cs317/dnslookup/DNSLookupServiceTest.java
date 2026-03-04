package ca.ubc.cs.cs317.dnslookup;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.*;

public class DNSLookupServiceTest {

    private DNSLookupService service;
    private Random random;
    private DNSCache cache;

    @BeforeEach
    public void startServer() throws SocketException, UnknownHostException {
        this.cache = DNSCache.getInstance();
        this.service = new DNSLookupService(new DNSLookupCUI());
        this.random = new Random();
    }

    private void buildQueryCommonTest(DNSQuestion question) {
        DNSMessage message = service.buildQuery(question);

        DNSMessage checkable = turnaround(message);
        checkQuery(question, checkable, message.getID());
    }

    private int checkQuery(DNSQuestion question, DNSMessage message, int transactionId) {
        // Reset message for checking
        int receivedTransactionId = message.getID();

        // Check transaction ID
        Assertions.assertEquals(transactionId, receivedTransactionId, "Returned transaction ID does not match ID used in query message");


        // Check if flags are set to zero (separate errors)
        Assertions.assertFalse(message.getQR(), "Message type (QR) not set to false (query)");
        Assertions.assertEquals(0, message.getOpcode(), "Operation code (OPCODE) not set to zero (standard query)");
        Assertions.assertFalse(message.getAA(), "Authoritative answer (AA) not set to false");
        Assertions.assertFalse(message.getRD(), "Recursive query requested (expected iterative query)");
        Assertions.assertFalse(message.getRA(), "Recursive query available not set to false");
        Assertions.assertEquals(0, message.getRcode(), "Rcode not set to zero");

        // Record counts
        Assertions.assertEquals(1, message.getQDCount(), "Incorrect number of queries");
        Assertions.assertEquals(0, message.getANCount(), "Incorrect number of answers");
        Assertions.assertEquals(0, message.getNSCount(), "Incorrect number of nameservers");
        Assertions.assertEquals(0, message.getARCount(), "Incorrect number of additional records");

        Assertions.assertEquals(question, message.getQuestion(), "Question not correctly encoded");

        return receivedTransactionId;
    }

    private void checkRRs(Collection<ResourceRecord> rrs) {
        for (ResourceRecord rr : rrs) {
            DNSQuestion question = rr.getQuestion();
            List<ResourceRecord> results = cache.getCachedResults(question);
            Assertions.assertTrue(results.contains(rr));
        }
    }

    private void processResponseCommonTest(boolean authoritative, int errorCode,
                                           Collection<DNSQuestion> questions,
                                           Collection<ResourceRecord> answers,
                                           Collection<ResourceRecord> nameservers,
                                           Collection<ResourceRecord> additional) throws DNSLookupService.DNSErrorException, DNSLookupService.DNSReplyTruncatedException {
        int responseID = random.nextInt(0x10000);
        DNSMessage response = buildResponse(responseID, authoritative, errorCode, questions, answers, nameservers, additional);
        Set<ResourceRecord> returnedRRs = service.processResponse(turnaround(response));
        Set<ResourceRecord> expectedRRs = new HashSet<>();
        checkRRs(answers);
        checkRRs(nameservers);
        checkRRs(additional);
        expectedRRs.addAll(answers);
        expectedRRs.addAll(nameservers);
        expectedRRs.addAll(additional);
        Assertions.assertEquals(expectedRRs, returnedRRs,
                "Returned resource records don't match those expected");
    }

    private DNSMessage turnaround(DNSMessage msg) {
        byte[] data = msg.getUsed();
        return new DNSMessage(data, data.length);
    }

    private DNSMessage buildResponse(int transactionID, boolean authoritative, int errorCode,
                                      Collection<DNSQuestion> questions,
                                      Collection<ResourceRecord> answers,
                                      Collection<ResourceRecord> nameservers,
                                      Collection<ResourceRecord> additional) {
        DNSMessage response = new DNSMessage((short)transactionID);
        response.setAA(authoritative);
        response.setRcode(errorCode);
        response.setQR(true);

        for (DNSQuestion question : questions)
            response.addQuestion(question);
        for (ResourceRecord record : answers)
            response.addResourceRecord(record, "answer");
        for (ResourceRecord record : nameservers)
            response.addResourceRecord(record, "nameserver");
        for (ResourceRecord record : additional)
            response.addResourceRecord(record, "additional");
        return response;
    }


    @Test
    public void testBuildQueryA() {
        buildQueryCommonTest(new DNSQuestion("ubc.ca", RecordType.A, RecordClass.IN));
    }

    @Test
    public void testProcessResponseSingleAnswer() throws UnknownHostException, DNSLookupService.DNSErrorException, DNSLookupService.DNSReplyTruncatedException {
        DNSQuestion question = new DNSQuestion("www.cs.ubc.ca", RecordType.A, RecordClass.IN);
        processResponseCommonTest(true, 0,
                Collections.singleton(question),
                Collections.singleton(new ResourceRecord(question, 3600, InetAddress.getByName("35.24.11.129"))),
                Collections.emptySet(), Collections.emptySet());
        processResponseCommonTest(false, 0,
                Collections.singleton(question),
                Collections.singleton(new ResourceRecord(question, 16482, InetAddress.getByName("103.233.44.22"))),
                Collections.emptySet(), Collections.emptySet());
    }


    @Test
    public void testProcessResponse_shouldThrow_whenQRisZero() {
        // Build a "query-like" packet (QR=0), but pass it into processResponse
        int id = random.nextInt(0x10000);
        DNSMessage resp = new DNSMessage((short) id);
        resp.setQR(false);     // <-- key: not a response
        resp.setAA(false);
        resp.setTC(false);
        resp.setRcode(0);

        DNSMessage wire = turnaround(resp);

        DNSLookupService.DNSErrorException ex = Assertions.assertThrows(
                DNSLookupService.DNSErrorException.class,
                () -> service.processResponse(wire)
        );
        Assertions.assertTrue(
                ex.getMessage().toLowerCase().contains("not a response"),
                "should indicate QR=0 / not a response"
        );
    }

    @Test
    public void testProcessResponse_shouldThrow_whenTruncated() {
        // Build a truncated response (QR=1, TC=1) → must trigger DNSReplyTruncatedException
        int id = random.nextInt(0x10000);
        DNSMessage resp = new DNSMessage((short) id);
        resp.setQR(true);
        resp.setAA(false);
        resp.setTC(true);      // <-- key: truncated
        resp.setRcode(0);

        DNSMessage wire = turnaround(resp);

        Assertions.assertThrows(
                DNSLookupService.DNSReplyTruncatedException.class,
                () -> service.processResponse(wire)
        );
    }

    @Test
    public void testProcessResponse_shouldThrow_whenRcodeNonZero() {
        // Build an error response (QR=1, Rcode!=0) → must trigger DNSErrorException
        int id = random.nextInt(0x10000);
        DNSMessage resp = new DNSMessage((short) id);
        resp.setQR(true);
        resp.setAA(false);
        resp.setTC(false);
        resp.setRcode(3);      // e.g., NXDOMAIN

        DNSMessage wire = turnaround(resp);

        DNSLookupService.DNSErrorException ex = Assertions.assertThrows(
                DNSLookupService.DNSErrorException.class,
                () -> service.processResponse(wire)
        );
        Assertions.assertTrue(
                ex.getMessage().contains("Rcode"),
                "should mention Rcode in the error"
        );
    }


}
