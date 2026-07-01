# Bài 3: Đọc Hiểu Code & Cập Nhật Đặc Tả Hệ Thống

## Prompt đã thiết kế

```
[Vai trò]
Hãy đóng vai một System Analyst kiêm Security Code Reviewer chuyên 
phân tích lỗ hổng logic nghiệp vụ trong hệ thống thương mại điện tử.

[Mục tiêu]
Thực hiện đồng thời 2 tác vụ trên đoạn code CartService.java dưới đây:
1. Chỉ ra TẤT CẢ lỗ hổng logic trong code hiện tại — đặc biệt chú ý 
   các trường hợp: quantity bị âm hoặc bằng 0, quantity vượt quá số 
   lượng tồn kho (Inventory), và userId không hợp lệ.
2. Xuất ra danh sách "Quy tắc nghiệp vụ (Business Rules)" theo chuẩn 
   SRS để bộ phận Dev có căn cứ thực hiện bản vá.

[Ngữ cảnh]
Hệ thống Guai-api đã được index trong Antigravity. Đoạn code cần 
phân tích:

@Service
public class CartService {
    @Autowired
    private CartRepository cartRepository;
    @Autowired
    private ProductRepository productRepository;

    public void addToCart(Long userId, Long productId, int quantity) {
        Product product = productRepository.findById(productId)
            .orElseThrow(() -> new ResourceNotFoundException("Product not found"));
        CartItem item = cartRepository.findByUserIdAndProductId(userId, productId);
        if (item != null) {
            item.setQuantity(item.getQuantity() + quantity);
        } else {
            item = new CartItem(userId, productId, quantity);
        }
        cartRepository.save(item);
    }
}

[Ràng buộc]
- Mỗi lỗ hổng phải nêu rõ: Mô tả lỗi, Kịch bản khai thác, Mức độ 
  nghiêm trọng (Critical/High/Medium).
- Mỗi Business Rule phải có: Mã BR (BR-CART-001...), Mô tả quy tắc, 
  Hành vi hệ thống khi vi phạm, HTTP Response trả về.

[Định dạng]
Phần 1: Bảng lỗ hổng logic. Phần 2: Danh sách Business Rules 
theo chuẩn SRS. Viết bằng tiếng Việt.
```

## Danh sách lỗ hổng logic và Business Rules do AI trả về

```
================================================================
PHẦN 1: PHÂN TÍCH LỖ HỔNG LOGIC TRONG CartService.java
================================================================

┌─────┬──────────────────────────────────────────────────────────┐
│ #   │ LỖ HỔNG 1: Không kiểm tra quantity <= 0                 │
├─────┼──────────────────────────────────────────────────────────┤
│ Mô tả│ Tham số quantity là kiểu int, chấp nhận mọi giá trị   │
│      │ bao gồm 0 và số âm. Không có validation đầu vào.       │
│ Kịch │ Kẻ tấn công gửi request addToCart(userId, productId,   │
│ bản  │ -5) → giỏ hàng có quantity âm → logic tính tiền bị sai │
│      │ → có thể tạo đơn hàng giá trị âm (chiếm đoạt tiền).   │
│ Mức  │ CRITICAL                                                │
│ độ   │                                                         │
└─────┴──────────────────────────────────────────────────────────┘

┌─────┬──────────────────────────────────────────────────────────┐
│ #   │ LỖ HỔNG 2: Không kiểm tra tồn kho (Inventory)           │
├─────┼──────────────────────────────────────────────────────────┤
│ Mô tả│ Code không so sánh quantity yêu cầu với product.stock. │
│      │ Cho phép thêm số lượng vượt quá hàng tồn kho.          │
│ Kịch │ Sản phẩm chỉ còn 2 trong kho, khách thêm 100 vào giỏ  │
│ bản  │ → khi thanh toán sẽ lỗi hoặc oversell.                 │
│ Mức  │ HIGH                                                    │
│ độ   │                                                         │
└─────┴──────────────────────────────────────────────────────────┘

┌─────┬──────────────────────────────────────────────────────────┐
│ #   │ LỖ HỔNG 3: Không kiểm tra tổng quantity sau cộng dồn    │
├─────┼──────────────────────────────────────────────────────────┤
│ Mô tả│ Khi item đã tồn tại, code cộng dồn quantity mới nhưng │
│      │ không kiểm tra tổng có vượt tồn kho không.              │
│ Kịch │ Giỏ có 3 SP, thêm 5 nữa = 8, nhưng kho chỉ còn 6.     │
│ bản  │ Kết quả: giỏ hàng có 8 SP nhưng kho chỉ có 6.         │
│ Mức  │ HIGH                                                    │
│ độ   │                                                         │
└─────┴──────────────────────────────────────────────────────────┘

┌─────┬──────────────────────────────────────────────────────────┐
│ #   │ LỖ HỔNG 4: Không kiểm tra userId hợp lệ                 │
├─────┼──────────────────────────────────────────────────────────┤
│ Mô tả│ Không verify userId có tồn tại trong DB hay không.     │
│      │ Không kiểm tra userId có khớp với user đang đăng nhập.  │
│ Kịch │ Kẻ tấn công truyền userId của người khác → thêm sản    │
│ bản  │ phẩm vào giỏ hàng của nạn nhân (IDOR vulnerability).   │
│ Mức  │ CRITICAL                                                │
│ độ   │                                                         │
└─────┴──────────────────────────────────────────────────────────┘

┌─────┬──────────────────────────────────────────────────────────┐
│ #   │ LỖ HỔNG 5: Không kiểm tra sản phẩm còn bán hay không    │
├─────┼──────────────────────────────────────────────────────────┤
│ Mô tả│ Code chỉ check product tồn tại, không check trạng thái │
│      │ (ACTIVE/INACTIVE/OUT_OF_STOCK).                          │
│ Kịch │ Sản phẩm bị ẩn/ngừng bán nhưng vẫn thêm được vào giỏ. │
│ bản  │                                                         │
│ Mức  │ MEDIUM                                                  │
│ độ   │                                                         │
└─────┴──────────────────────────────────────────────────────────┘


================================================================
PHẦN 2: DANH SÁCH BUSINESS RULES (CHUẨN SRS)
================================================================

BR-CART-001: Validate số lượng đầu vào
───────────────────────────────────────
Quy tắc: Tham số quantity phải là số nguyên dương (> 0).
Hành vi khi vi phạm: Từ chối request, không thao tác DB.
Response: HTTP 400 Bad Request
  {"error": "INVALID_QUANTITY", 
   "message": "Số lượng phải lớn hơn 0."}

BR-CART-002: Kiểm tra tồn kho trước khi thêm vào giỏ
───────────────────────────────────────
Quy tắc: quantity yêu cầu phải <= product.stock (số lượng tồn kho).
Nếu item đã tồn tại trong giỏ: (item.quantity + quantity mới) <= stock.
Hành vi khi vi phạm: Từ chối, thông báo số lượng tối đa có thể mua.
Response: HTTP 409 Conflict
  {"error": "INSUFFICIENT_STOCK", 
   "message": "Sản phẩm chỉ còn {stock} trong kho.",
   "availableStock": 6}

BR-CART-003: Xác thực quyền sở hữu giỏ hàng
───────────────────────────────────────
Quy tắc: userId trong request phải trùng khớp với userId của người 
dùng đang đăng nhập (lấy từ JWT token trong SecurityContext).
Hành vi khi vi phạm: Từ chối, ghi log cảnh báo bảo mật.
Response: HTTP 403 Forbidden
  {"error": "ACCESS_DENIED", 
   "message": "Không có quyền thao tác giỏ hàng này."}

BR-CART-004: Kiểm tra trạng thái sản phẩm
───────────────────────────────────────
Quy tắc: Sản phẩm phải ở trạng thái ACTIVE mới được thêm vào giỏ.
Sản phẩm INACTIVE hoặc OUT_OF_STOCK bị từ chối.
Hành vi khi vi phạm: Từ chối, thông báo sản phẩm không khả dụng.
Response: HTTP 400 Bad Request
  {"error": "PRODUCT_UNAVAILABLE", 
   "message": "Sản phẩm hiện không còn bán."}

BR-CART-005: Giới hạn số lượng tối đa mỗi sản phẩm trong giỏ
───────────────────────────────────────
Quy tắc: Tổng quantity của 1 sản phẩm trong giỏ không vượt quá 
MAX_QUANTITY_PER_ITEM (mặc định: 99).
Hành vi khi vi phạm: Từ chối, thông báo giới hạn.
Response: HTTP 400 Bad Request
  {"error": "QUANTITY_LIMIT_EXCEEDED", 
   "message": "Mỗi sản phẩm tối đa 99 trong giỏ hàng."}
```
