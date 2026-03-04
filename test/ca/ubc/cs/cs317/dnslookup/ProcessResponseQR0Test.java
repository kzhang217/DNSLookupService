package ca.ubc.cs.cs317.dnslookup;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.net.SocketException;
import java.net.UnknownHostException;

public class ProcessResponseQR0Test {
    @Test
    public void testProcessResponse_QR0_ShouldThrowException() throws SocketException, UnknownHostException {
        // prepare a fake DNS response with QR = 0 (means it's a query, not a response)
        DNSMessage fakeMsg = new DNSMessage((short) 12345);
        fakeMsg.setQR(false); // simulate "not a response"
        fakeMsg.setRcode(0);
        fakeMsg.setTC(false);

        // use DNSLookupCUI as verbose printer implementation
        DNSLookupService service = new DNSLookupService(new DNSLookupCUI());

        // expect DNSErrorException: "Not a response (QR=0)"
        Assertions.assertThrows(
                DNSLookupService.DNSErrorException.class,
                () -> service.processResponse(fakeMsg),
                "Should throw DNSErrorException for QR=0"
        );
    }

}
