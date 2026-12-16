package safe;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class TeamsTest {
 @Test void requireBothCredentialsForEveryNewMember(){
   String a=TestRam.IDS.get(0),b=TestRam.IDS.get(1);
   var both=List.of(a,b);
   assertThrows(Ledger.Problem.class,()->Teams.validate(both,List.of(a),List.of(a),List.of(a)));
   Teams.validate(both,both,List.of(a),List.of(b));
   Teams.validate(List.of(a),List.of(a),both,List.of());
   assertThrows(Ledger.Problem.class,()->Teams.validate(List.of(a),List.of(b),both,both));
   assertThrows(Ledger.Problem.class,()->Teams.validate(both,List.of(),both,both));
 }
}
