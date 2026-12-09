typedef int (*Callback)(void);

static int target_a(void) { return 3; }
static int target_b(void) { return 7; }
static Callback volatile slot;

int main(void)
{
    slot = target_a;
    int first = slot();
    slot = target_b;
    int second = slot();
    return first + second;
}
