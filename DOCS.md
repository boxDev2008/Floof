# Learn Floof

Floof is a small compiled language that feels like C, with some modern additions: modules, generics, overloading, `match` and easy printing. This guide teaches it through complete programs you can copy, build and run.

Every example below is a full `main.floof` and shows what it prints.

---

## 1. Your first program

Save this as `main.floof`, then compile and run it:

```rust
module main;

pub i32 main()
{
    println("Hello Floof!");
    return 0;
}
```

```sh
floof main.floof
./main
```

```
Hello Floof!
```

The first line says which module the file belongs to. Every file starts with one (see [Modules and files](#11-modules-and-files)).

`floof` works like a C compiler: give it files, or a folder to compile every `.floof` file inside it. See [Compiling](#15-compiling) for the options.

---

## 2. Variables and printing

```rust
module main;

pub i32 main()
{
    i32 apples = 12;
    f32 price = 0.35;
    bool on_sale = true;
    const char* shop = "Floof Market";

    f32 total = apples * price;
    if on_sale
    {
        total = total * 0.8;
    }

    println("{} apples from {} cost {}", apples, shop, total);
    return 0;
}
```

```
12 apples from Floof Market cost 3.36
```

A variable is declared as `type name = value;`, like in C. You always write the type.

`println` replaces each `{}` with the next argument, whatever its type. `print` does the same without the newline. To print a literal brace, write `{{` or `}}`.

The types you'll use most:

```rust
bool   char   i8  i16  i32  i64   u8  u16  u32  u64   usize  ssize   f32  f64
```

Text is `const char*`, a C string. Strings and characters understand the escapes `\n \t \r \0 \a \b \f \v \e \\ \' \"`, `\xHH` for a byte, and `\u{1F43E}` for a Unicode character (stored as UTF-8). Numbers can be written in hex, like `0xFF`.

---

## 3. Loops and conditions

`if`, `while` and `for` take no parentheses around the condition, but the body always needs `{ }`.

```rust
module main;

pub i32 main()
{
    for i32 i = 1; i <= 15; i++
    {
        if i % 15 == 0 { println("FizzBuzz"); continue; }
        if i % 3 == 0  { println("Fizz");     continue; }
        if i % 5 == 0  { println("Buzz");     continue; }
        println("{}", i);
    }

    i32 n = 27;
    i32 steps = 0;
    while n != 1
    {
        if n % 2 == 0 { n = n / 2; }
        else { n = 3 * n + 1; }
        steps++;
    }
    println("27 reaches 1 after {} steps", steps);
    return 0;
}
```

```
1
2
Fizz
...
14
FizzBuzz
27 reaches 1 after 111 steps
```

Chain conditions with `else if`:

```rust
if n < 10 { println("small"); }
else if n < 100 { println("medium"); }
else { println("large"); }
```

There's also `do { ... } while cond;`, along with `break` and `continue`.

---

## 4. Functions

```rust
module main;

f32 area(f32 radius)
{
    return 3.14159 * radius * radius;
}

f32 area(f32 width, f32 height)
{
    return width * height;
}

greet(const char* name, const char* greeting = "Hello")
{
    println("{}, {}!", greeting, name);
}

pub i32 main()
{
    println("circle: {}", area(2.0f));
    println("rectangle: {}", area(3.0f, 4.0f));

    greet("Floof");
    greet("Floof", "Good morning");
    return 0;
}
```

```
circle: 12.56636
rectangle: 12
Hello, Floof!
Good morning, Floof!
```

This shows the main features of functions:

- The **return type** goes before the name. If you leave it out (like `greet`), the function returns nothing. Writing `void` also works.
- Several functions can share a name if their parameters differ. This is **overloading**, as with the two `area` functions.
- A parameter can have a **default value**.
- `pub` makes a function visible to other files. `main` should be `pub`.

### Passing functions around

A function type is written as the return type followed by the parameter types, so `i32 (i32, i32)` is "takes two `i32`s, returns an `i32`". `typename` gives a type a shorter name:

```rust
module main;

typename Op = i32 (i32, i32);

i32 add(i32 a, i32 b) { return a + b; }
i32 mul(i32 a, i32 b) { return a * b; }

i32 fold(i32* values, i32 count, i32 start, Op op)
{
    i32 acc = start;
    for i32 i = 0; i < count; i++ { acc = op(acc, values[i]); }
    return acc;
}

pub i32 main()
{
    i32[4] values = [1, 2, 3, 4];
    println("sum {}", fold(values, 4, 0, add));
    println("product {}", fold(values, 4, 1, mul));
    return 0;
}
```

```
sum 10
product 24
```

Arrays are written as `type[size] name`. With `i32[] values = [...]`, the size is counted for you. A fixed array is passed to a function as a pointer to its first element, like in C, unless the parameter is itself an array type such as `i32[4]`. Then the whole array is copied, and functions can return arrays the same way.

---

## 5. Structs

```rust
module main;

struct Vec2
{
    f32 x;
    f32 y;
}

struct Player
{
    const char* name;
    Vec2 pos;
    i32 health = 100;
    i32 coins;
}

Vec2 add(Vec2 a, Vec2 b)
{
    return { a.x + b.x, a.y + b.y };
}

move(Player* p, Vec2 delta)
{
    p.pos = add(p.pos, delta);
}

pub i32 main()
{
    Player hero = Player{ name: "Hero", pos: { 0, 0 } };
    println("{} starts at ({}, {}) with {} health", hero.name, hero.pos.x, hero.pos.y, hero.health);

    move(&hero, { 3, 1 });
    move(&hero, Vec2{ 1, 1 });
    hero.coins += 5;

    println("{} is now at ({}, {}) with {} coins", hero.name, hero.pos.x, hero.pos.y, hero.coins);
    return 0;
}
```

```
Hero starts at (0, 0) with 100 health
Hero is now at (4, 2) with 5 coins
```

What to notice:

- Fields can have **defaults** (`health = 100`). Fields with no default start at zero.
- You can fill a struct **in order** (`Vec2{ 1, 1 }`) or **by name** (`Player{ name: "Hero" }`).
- If Floof already knows the type, you can skip the name and write just `{ 3, 1 }`.
- Use `.` on pointers too: `p.pos` works when `p` is a `Player*`. Floof has no `->`.

---

## 6. Enums and match

```rust
module main;

enum Shape { Circle, Square, Triangle }

struct Thing
{
    Shape shape;
    f32 size;
}

f32 area(Thing t)
{
    match t.shape
    {
        Shape.Circle   { return 3.14159 * t.size * t.size; }
        Shape.Square   { return t.size * t.size; }
        Shape.Triangle { return t.size * t.size * 0.433; }
    }
    return 0;
}

const char* name(Shape s)
{
    match s
    {
        Shape.Circle { return "circle"; }
        Shape.Square { return "square"; }
        else         { return "triangle"; }
    }
    return "";
}

pub i32 main()
{
    Thing[] things = [
        Thing{ Shape.Circle, 1 },
        Thing{ Shape.Square, 2 },
        Thing{ Shape.Triangle, 3 }
    ];

    for i32 i = 0; i < 3; i++
    {
        println("{} of size {} has area {}", name(things[i].shape), things[i].size, area(things[i]));
    }
    return 0;
}
```

```
circle of size 1 has area 3.14159
square of size 2 has area 4
triangle of size 3 has area 3.897
```

Enum values are always written with the enum's name: `Shape.Circle`. You can give them numbers and pick the underlying integer type:

```rust
enum Key : u16 { Space = 32, Escape = 256, Enter }   // Enter is 257
```

`match` runs exactly one block. Cases don't fall through, and `else` catches anything left over. It works on enums, integers and characters, and also on types (section 9).

### Enums that hold data

An enum value can carry values of its own, written like a function's parameters. The names are optional and only document what each value means. `match` takes them back out: a case like `Shape.Circle(r)` runs when the value is a circle and puts its radius in a new variable `r`.

```rust
module main;

struct Vec2
{
    f32 x;
    f32 y;
}

enum Shape
{
    Circle(f32 radius),
    Rect(Vec2 size, bool filled),
    Empty
}

f32 area(Shape s)
{
    match s
    {
        Shape.Circle(r)     { return 3.14159 * r * r; }
        Shape.Rect(size, _) { return size.x * size.y; }
        Shape.Empty         { return 0; }
    }
    return 0;
}

pub i32 main()
{
    Shape[] shapes = [ Shape.Circle(1), Shape.Rect({ 2, 3 }, true), Shape.Empty ];
    for i32 i = 0; i < 3; i++
    {
        println("area {}", area(shapes[i]));
    }
    return 0;
}
```

```
area 3.14159
area 6
area 0
```

- Make a value by calling it: `Shape.Circle(1)`. A value that holds nothing is written without `()`: `Shape.Empty`.
- `_` skips a value you don't need, in a `match` case or an `==` test. Leave the parentheses out, as in `Shape.Circle { }`, to skip all of them.
- The names in a pattern are copies. Changing `r` doesn't change the shape.
- A `match` on such an enum must handle every value or have an `else`. Leaving one out is a compile error.
- To check for one value, compare with `==`, with the enum value on either side. Leave out the `()` to accept any data, or list a value for each piece of data to compare it:

  ```rust
  if *e == MgappEvent.WindowClose { quit = true; }
  if *e == MgappEvent.Char { println("something was typed"); }
  if *e == MgappEvent.Char(67) { println("C was typed"); }
  if *e == MgappEvent.KeyDown(MG_KEY_ESCAPE) { quit = true; }
  ```

  A new name instead of a value is filled in when the test passes, and can be used in the block and after `&&` in the same condition. Names and values can be mixed:

  ```rust
  if *e == MgappEvent.Char(codepoint) && codepoint < 128 { println("typed {}", codepoint); }
  if *e == MgappEvent.Resize(800, height) { println("800 wide, {} high", height); }
  if *e == MgappEvent.Resize(_, 600) { println("600 high"); }
  while next_event() == MgappEvent.Resize(w, h) { mgfx_resize(w, h); }
  ```

  A test that fills in names works only as an `if`, `while` or `for` condition, or joined to one with `&&`; one without names works anywhere, also with `!=`. Constants, literals and expressions are compared. Writing the name of an existing variable is an error, so a typo can't silently compare instead of filling in; write it in parentheses, like `MgappEvent.Char((wanted))`, to compare against it.
- The enum is stored like the C struct `struct { union { ... } values; tag_type tag; }`: room for its largest value, then the tag. Its base type sets the tag's type, and the tag numbers can be set as for any enum, so it can stand in for a C struct laid out that way. It works anywhere a struct does: in fields, lists, parameters and return values.

---

## 7. Pointers and memory

Floof manages memory by hand, like C, with two keywords: `new` allocates and `free` releases.

```rust
module main;

struct Node
{
    i32 value;
    Node* next;
}

Node* push_front(Node* head, i32 value)
{
    Node* node = new Node;
    node.value = value;
    node.next = head;
    return node;
}

pub i32 main()
{
    Node* list = null;
    for i32 i = 1; i <= 5; i++
    {
        list = push_front(list, i * 10);
    }

    for Node* n = list; n != null; n = n.next
    {
        print("{} ", n.value);
    }
    println("");

    while list != null
    {
        Node* next = list.next;
        free list;
        list = next;
    }

    i32* squares = new i32[8];
    for i32 i = 0; i < 8; i++ { squares[i] = i * i; }
    println("7 squared is {}", squares[7]);
    free squares;
    return 0;
}
```

```
50 40 30 20 10
7 squared is 49
```

- `new T` gives you one zeroed `T`, with the struct's field defaults applied.
- `new T[n]` gives you `n` of them.
- `free ptr;` releases memory from `new`, from `malloc`, or from any standard library function that says "Release with `free`".
- `&x` takes an address and `*p` dereferences, just like C.

---

## 8. Generics

Write a function or struct once and use it with any type:

```rust
module main;

struct Stack<T>
{
    T[16] items;
    i32 count;
}

push<T>(Stack<T>* s, T value)
{
    s.items[s.count] = value;
    s.count++;
}

T pop<T>(Stack<T>* s)
{
    s.count--;
    return s.items[s.count];
}

T biggest<T: numeric>(T a, T b)
{
    return a > b ? a : b;
}

pub i32 main()
{
    Stack<i32> numbers = { count: 0 };
    push(&numbers, 1);
    push(&numbers, 2);
    push(&numbers, 3);
    println("popped {}", pop(&numbers));

    Stack<const char*> words = { count: 0 };
    push(&words, "hello");
    push(&words, "world");
    println("popped {}", pop(&words));

    println("{} {}", biggest(3, 9), biggest(2.5f, 1.5f));
    return 0;
}
```

```
popped 3
popped world
9 2.5
```

Floof usually works out `T` from the arguments. If it can't, write it yourself: `pop<i32>(&numbers)`.

`<T: numeric>` is a **constraint**: `biggest` only accepts number types. The built-in groups are `integer`, `signed`, `unsigned`, `float`, `numeric` and `pointer`. You can also list exact types with `|`, as in `<T: i32 | f32>`.

---

## 9. Any number of arguments

```rust
module main;

i32 sum(..i32 numbers)
{
    i32 total = 0;
    for usize i = 0; i < numbers.len; i++
    {
        total += numbers[i];
    }
    return total;
}

log(const char* level, const char* fmt, ..any args)
{
    print("[{}] ", level);
    println(fmt, ..args);
}

describe(any value)
{
    match typeof(value)
    {
        i32  { println("an i32: {}", cast(i32) value); }
        f32  { println("an f32: {}", cast(f32) value); }
        bool { println("a bool: {}", cast(bool) value); }
        else { println("something else"); }
    }
}

pub i32 main()
{
    println("sum = {}", sum(1, 2, 3, 4));
    log("info", "loaded {} files in {} ms", 12, 3.5f);
    log("warn", "disk is {}% full", 91);

    describe(42);
    describe(1.5f);
    describe(true);
    describe("text");
    return 0;
}
```

```
sum = 10
[info] loaded 12 files in 3.5 ms
[warn] disk is 91% full
an i32: 42
an f32: 1.5
a bool: true
something else
```

- `..i32 numbers` takes any number of `i32`s. Inside the function, `numbers.len` is the count and `numbers[i]` is each value.
- `..any args` accepts values of any type. This is how `println` itself works.
- `..args` passes them all on to another function, as `log` does with `println`.
- An `any` remembers its type: `typeof(value)` tells you which one, and `cast(T) value` gets the value back.

---

## 10. Lists, maps and strings

The `core` library has the basics you'll want in every program.

```rust
module main;

using containers as *;
using string;

pub i32 main()
{
    const char*[] words = ["cat", "dog", "cat", "bird", "dog", "cat"];

    HashMap<const char*, i32> counts = hash_map_new<const char*, i32>();
    for usize i = 0; i < 6; i++
    {
        i32* count = hash_map_get(&counts, words[i]);
        if count == null { hash_map_set(&counts, words[i], 1); }
        else { *count += 1; }
    }

    usize it = 0;
    const char* word;
    i32 count;
    while hash_map_next<const char*, i32>(&counts, &it, &word, &count)
    {
        println("{}: {}", word, count);
    }
    hash_map_free(&counts);

    List<i32> evens = list_new<i32>();
    for i32 i = 0; i < 10; i += 2 { list_push(&evens, i); }
    println("{} evens, the last is {}", evens.size, evens.data[evens.size - 1]);
    list_free(&evens);

    string.Builder b = string.builder_make();
    string.write_string(&b, "evens:");
    for i32 i = 0; i < 10; i += 2 { string.write_format(&b, " {}", i); }
    println(string.to_cstring(&b));
    string.builder_destroy(&b);

    char* msg = string.format("{} + {} = {}", 2, 3, 5);
    println(msg);
    free msg;
    return 0;
}
```

```
bird: 1
cat: 3
dog: 2
5 evens, the last is 8
evens: 0 2 4 6 8
2 + 3 = 5
```

A `HashMap` has no fixed order, so the words may print in a different order. If you need sorted keys, use `Map` instead.

To use your own struct as a key, add a file with `module hash;` that declares `pub u64 hash(Key k)` and `pub bool equal(Key a, Key b)` for it. For a `Map`, add a file with `module containers;` that declares `pub i32 compare(Key a, Key b)`.

| You want | Use |
|---|---|
| A growable array | `List<T>`: `list_push`, `list_pop`, `list_insert`, `list_remove_at`, and `list.data[i]` to read or write |
| Key → value lookup | `HashMap<K, V>`: `hash_map_set`, `hash_map_get`, `hash_map_remove`, `hash_map_next` |
| Key → value, sorted | `Map<K, V>`: the same functions with a `map_` prefix |
| Text helpers | `string.equal`, `has_prefix`, `contains`, `index`, `clone`, `format` |
| Build up a string | `string.Builder` with `write_string`, `write_int`, `write_format`, ... |
| Files and folders | `filesystem.read_file`, `write_file`, `exists`, `dir_open`, `path_join`, ... (`using filesystem;`) |
| Vectors, matrices, random numbers | `math.Vec2`, `Vec3`, `Mat4`, `Rng`, `lerp`, `clamp`, ... (`using math;`) |

---

## 11. Modules and files

Every file starts by naming the **module** it belongs to. A module can be one file or spread over many: all files that say `module zoo;` make up the module `zoo`, wherever they are in the folder you compile (`floof src -o zoo`).

**`src/zoo/cat.floof`**

```rust
module zoo;

pub struct Cat
{
    const char* name;
    i32 lives = 9;
}

pub speak(Cat c)
{
    count_visit();
    println("{} says meow ({} lives left)", c.name, c.lives);
}
```

**`src/zoo/dog.floof`**: more of the same module

```rust
module zoo;

pub struct Dog
{
    const char* name;
    bool good = true;
}

i32 visits = 0;

count_visit() { visits += 1; }      // no `pub`: only module zoo can use it

pub i32 total_visits() { return visits; }

pub speak(Dog d)
{
    count_visit();
    println("{} says woof", d.name);
}
```

**`src/util.floof`**

```rust
module util;

pub banner(const char* title)
{
    println("=== {} ===", title);
}
```

**`src/main.floof`**

```rust
module main;

using zoo;
using util as *;

pub i32 main()
{
    banner("The Zoo");

    zoo.Cat tom = { name: "Tom" };
    zoo.Dog rex = { name: "Rex" };
    zoo.speak(tom);
    zoo.speak(rex);
    println("{} visits", zoo.total_visits());
    return 0;
}
```

```
=== The Zoo ===
Tom says meow (9 lives left)
Rex says woof
2 visits
```

How it fits together:

- `module zoo;` must be the first line of the file. A module name is a single word, like `zoo` or `stb_image`.
- Inside a module, every file sees everything the other files declare, `pub` or not. Here `cat.floof` calls `count_visit` from `dog.floof`.
- Other modules only see the `pub` names.
- `using zoo;` lets you use the module as `zoo.Cat` and `zoo.speak`.
- `using stb_image as img;` gives the module a shorter name to write: `img.stbi_load(...)`.
- `using util as *;` drops the prefix, so you can write `banner(...)` directly. If two of these modules have the same name, you have to write it with the prefix.
- `using` lines go at the top of the file, after `module`.

---

## 12. Calling C

You can declare any C function with `extern` and call it:

```rust
module main;

extern i32 puts(const char* s);
extern i32 printf(const char* fmt, ...);
extern i32 abs(i32 x);

pub i32 main()
{
    puts("straight from libc");
    printf("%d + %d = %d\n", 2, 2, 4);
    printf("abs(-7) = %d\n", abs(-7));
    return 0;
}
```

```
straight from libc
2 + 2 = 4
abs(-7) = 7
```

- If the C function passes or returns **structs by value**, write `extern "C"`. That makes Floof use the C rules for structs.
- To link a C library, add `require "name";` at the top of the file. Floof passes it to the linker as `-lname`, but only if that file is actually used.

```rust
require "sqlite3";
```

The standard library already declares most of libc for you, in the module `libc`:

```rust
using libc;
usize n = libc.strlen("hello");
```

---

## 13. Making a game with raylib

The `vendor` library has ready-made bindings for **raylib, GLFW, Vulkan, SQLite, Lua, Box2D, miniaudio, Dear ImGui**, the **stb** libraries and **Magma** (`mgapp` for windows and input, `mgfx` for graphics). Here is a complete little toy that uses raylib. Hold the mouse button to spawn bouncing balls:

```rust
module main;

using raylib as *;
using containers as *;

struct Ball
{
    Vector2 pos;
    Vector2 vel;
    f32 radius;
    Color color;
}

spawn(List<Ball>* balls, Vector2 at)
{
    Ball ball = {
        pos: at,
        vel: { cast(f32) GetRandomValue(-300, 300), cast(f32) GetRandomValue(-500, -200) },
        radius: cast(f32) GetRandomValue(8, 24),
        color: ColorFromHSV(cast(f32) GetRandomValue(0, 360), 0.7, 0.95)
    };
    list_push(balls, ball);
}

update(Ball* b, f32 dt)
{
    b.vel.y += 900 * dt;
    b.pos.x += b.vel.x * dt;
    b.pos.y += b.vel.y * dt;

    f32 floor = cast(f32) GetScreenHeight() - b.radius;
    if b.pos.y > floor
    {
        b.pos.y = floor;
        b.vel.y = -b.vel.y * 0.8;
    }
    if b.pos.x < b.radius || b.pos.x > cast(f32) GetScreenWidth() - b.radius
    {
        b.vel.x = -b.vel.x;
    }
}

pub i32 main()
{
    InitWindow(800, 600, "Floof balls");
    SetTargetFPS(60);

    List<Ball> balls = list_new<Ball>();

    while !WindowShouldClose()
    {
        if IsMouseButtonDown(MouseButton.MOUSE_BUTTON_LEFT)
        {
            spawn(&balls, GetMousePosition());
        }

        f32 dt = GetFrameTime();
        for usize i = 0; i < balls.size; i++
        {
            update(&balls.data[i], dt);
        }

        BeginDrawing();
        ClearBackground(Color{ 24, 24, 32, 255 });
        for usize i = 0; i < balls.size; i++
        {
            Ball b = balls.data[i];
            DrawCircleV(b.pos, b.radius, b.color);
        }
        DrawText("Hold the left mouse button", 20, 20, 20, RAYWHITE);
        EndDrawing();
    }

    list_free(&balls);
    CloseWindow();
    return 0;
}
```

Each library is its own module: `raylib`, `glfw`, `vulkan`, `sqlite`, `lua`, `box2d`, `miniaudio` and `imgui`, and one per stb library, named after its header: `stb_image`, `stb_truetype`, `stb_rect_pack`, and so on.

raylib itself must be installed on your system (for example `pacman -S raylib` or `apt install libraylib-dev`). Box2D, miniaudio, ImGui and stb are built by `tools/thirdparty/build.sh`.

---

## 14. Windows, Linux and build flags

Add `@feat(...)` after a declaration to keep it only on certain platforms or builds:

```rust
module main;

const char* os_name() @feat(LINUX) { return "Linux"; }
const char* os_name() @feat(WIN32) { return "Windows"; }

trace(const char* msg) @feat(VERBOSE) { println("trace: {}", msg); }
trace(const char* msg) @feat(QUIET) { }

pub i32 main()
{
    println("running on {}", os_name());
    return 0;
}
```

```
running on Linux
```

These flags are set for you, based on the target and build: `LINUX`, `WIN32`, `DARWIN`, `POSIX`, `X86_64`, `AARCH64`, `ARCH_64_BIT`, `LITTLE_ENDIAN`, and `DEBUG` (when you compile with `-g`). Define your own with `-D`:

```sh
floof mygame -D VERBOSE
```

### Other attributes

```rust
struct Particle @align(16) { f32 x; f32 y; }     // align to 16 bytes
f32 sq(f32 x) @inline { return x * x; }          // always inline
crash() @noreturn { libc.exit(1); }              // never returns
packed struct Header { u8 tag; u32 size; }       // no padding: 5 bytes

attrdef @hot = @inline;                          // make your own attribute
f32 cube(f32 x) @hot { return x * x * x; }
```

---

## 15. Compiling

```sh
floof main.floof                      # one file: builds ./main
floof main.floof util.floof -o app    # several files
floof mygame                          # every .floof file under mygame/: builds ./mygame
floof mygame -g -D VERBOSE -o bin/mygame
floof mygame -L third_party -l mylib  # link a C library
floof mygame extra.o                  # other files go straight to the linker
```

| Option     | What it does                                              |
| ---------- | --------------------------------------------------------- |
| `-o file`  | Name of the executable (default: the first input's name)  |
| `-D FLAG`  | Define a `@feat` flag                                     |
| `-g`       | Debug info, and the `DEBUG` flag is set                   |
| `-L dir`   | Extra folder to search for C libraries                    |
| `-l name`  | Link a C library                                          |

Libraries named by a module's `require` are linked for you.

The whole standard library (`libc`, `core`, `vendor`) is always available; Floof only compiles the modules your program actually uses.

The compiler finds its standard library in the `lib/` folder next to it, or in `$FLOOF_HOME/lib`.

For editor support, run `floof lsp` as a language server. `extensions/floof-lang-syntax` contains a VS Code extension. The server treats each workspace folder as one program; set `floof.defines` to the `-D` flags you build with.

---

## Cheat sheet

```rust
// modules
module game;                        // the first line of every file
using math;                         math.Vec2 v;
using math as m;                    m.Vec2 v;
using math as *;                    Vec2 v;

// declarations
i32 x = 5;                          const f32 PI = 3.14;
i32[4] arr = [1, 2, 3, 4];          i32[] inferred = [1, 2, 3];
Vec2* p = new Vec2;                 free p;
typename Id = u32;                  typename Callback = void (i32 code);

// functions
i32 add(i32 a, i32 b = 1) { ... }   // the return type comes first
log(const char* fmt, ..any args)    // no return type means void
T first<T>(T* items) { ... }        // generic

// types and data
struct Vec2 { f32 x; f32 y = 0; }   Vec2 v = { x: 1 };
enum Dir { Up, Down }               Dir d = Dir.Up;
enum Msg { Quit, Move(i32 x, i32 y) }   Msg m = Msg.Move(1, 2);

// expressions
cast(f32) count      sizeof(Vec2)      typeof(x) == i32      a > b ? a : b
flags |= BIT;        mask &= 0xFF;     x <<= 2;              "tab\t\x41\u{e9}"

// control flow
if x > 0 { } else if x < 0 { } else { }
while running { }
do { } while again;
for i32 i = 0; i < n; i++ { }
match value { 1 { } 2 { } else { } }
match m { Msg.Move(x, y) { } Msg.Quit { } }
if m == Msg.Move(x, y) { }          if m == Msg.Move(0, y) { }          if m == Msg.Move { }
```

## Operator precedence

From loosest to tightest:

| Operators | |
|---|---|
| `= += -= *= /= %= &= \|= ^= <<= >>=` | assignment |
| `? :` | ternary |
| `\|\|` | logical or |
| `&&` | logical and |
| `== != < <= > >=` | comparison |
| `\|` | bitwise or |
| `^` | bitwise xor |
| `&` | bitwise and |
| `<< >>` | shift |
| `+ -` | addition |
| `* / %` | multiplication |

Unlike C, the bitwise operators bind tighter than comparisons, so `x & MASK == 0` means `(x & MASK) == 0`.
